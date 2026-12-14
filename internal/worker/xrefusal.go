package worker

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// X refuses some accounts rather than some reads. A suspended account still
// passes session validation and reads posts, but X answers its searches with
// HTTP 404 and, now and then, with HTTP 200 carrying the
// LatestTabSrpDenySuspendedUsers gate error instead of results. A locked
// account (code 326) is refused until its owner unlocks it on x.com. Each of
// those searches is a job the node accepted and failed, so the identity's
// search (or, when locked, every read) rests here instead: the heartbeat then
// reports no runnable capacity for it and the coordinator offers that work to
// other nodes. The rest ends on its own, so an account X restores comes back
// without anyone at the node, and a read that X answers with data ends the
// search backoff.

// xVerdict is what one proven X answer says about the account that asked.
type xVerdict int

const (
	xVerdictOther xVerdict = iota
	// xVerdictSearchNotFound is a SearchTimeline HTTP 404. Healthy accounts
	// see one now and then; a suspended account sees little else.
	xVerdictSearchNotFound
	// xVerdictSuspended is X's search gate for suspended accounts.
	xVerdictSuspended
	// xVerdictAccountSuspended is code 64: X suspended the account from reads.
	xVerdictAccountSuspended
	// xVerdictLocked is code 326: X locked the account.
	xVerdictLocked
)

const (
	// xRefusalPeek bounds the part of an answer inspected. X's refusals are
	// under a kilobyte; a larger answer is never read as one.
	xRefusalPeek = 16 << 10
	// xSearchMisses SearchTimeline 404s in a row start a search rest.
	xSearchMisses = 3
	// xSearchRestBase is the first such rest; each one after it, without a
	// search that X answered with data in between, lasts twice as long, up
	// to xSearchRestMax. The suspended gate rests search for xSearchRestMax.
	xSearchRestBase = 30 * time.Minute
	xSearchRestMax  = 6 * time.Hour
	// xLockedRest is how long a locked account takes no reads before the node
	// asks X again.
	xLockedRest = time.Hour
)

// xRefusal is one identity's refusal state. Callers hold XClients.mu.
type xRefusal struct {
	// all is when a locked account may read again; search, when it may search.
	all, search time.Time
	// misses counts SearchTimeline 404s since the last search with data;
	// rests counts the search rests started since then.
	misses, rests int
}

func (r *xRefusal) until(operation string) time.Time {
	at := r.all
	if operation == "SearchTimeline" && r.search.After(at) {
		at = r.search
	}
	return at
}

// xAnswerTap keeps the start of a proven answer as x-go reads it, so the
// verdict costs no read of its own and x-go's decode timing is unchanged.
type xAnswerTap struct {
	io.ReadCloser
	operation string
	status    int
	head      []byte
}

func tapXAnswer(operation string, resp *http.Response) *xAnswerTap {
	if resp == nil || resp.Body == nil {
		return nil
	}
	t := &xAnswerTap{ReadCloser: resp.Body, operation: operation, status: resp.StatusCode}
	resp.Body = t
	return t
}

func (t *xAnswerTap) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if room := xRefusalPeek + 1 - len(t.head); room > 0 && n > 0 {
		t.head = append(t.head, p[:min(n, room)]...)
	}
	return n, err
}

// verdict classifies the answer once x-go has read it: by its status, and by
// its body when that was small enough to keep whole.
func (t *xAnswerTap) verdict() xVerdict {
	if t == nil {
		return xVerdictOther
	}
	body := t.head
	if len(body) > xRefusalPeek {
		body = nil
	}
	return xVerdictFrom(t.operation, t.status, body)
}

func xVerdictCode(raw json.RawMessage) int {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return 0
	}
	var n int
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if parsed, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			return parsed
		}
	}
	return 0
}

func xVerdictFrom(operation string, status int, body []byte) xVerdict {
	var envelope struct {
		Errors []struct {
			Code       json.RawMessage `json:"code"`
			Message    string          `json:"message"`
			Extensions struct {
				Code json.RawMessage `json:"code"`
			} `json:"extensions"`
		} `json:"errors"`
	}
	if len(bytes.TrimSpace(body)) > 0 && json.Unmarshal(body, &envelope) == nil {
		for _, e := range envelope.Errors {
			code, extCode := xVerdictCode(e.Code), xVerdictCode(e.Extensions.Code)
			if code == 326 || extCode == 326 {
				return xVerdictLocked
			}
			if code == 64 || extCode == 64 {
				return xVerdictAccountSuspended
			}
		}
		if operation == "SearchTimeline" {
			for _, e := range envelope.Errors {
				if strings.Contains(e.Message, "DenySuspendedUsers") {
					return xVerdictSuspended
				}
			}
		}
	}
	if operation == "SearchTimeline" && status == http.StatusNotFound {
		return xVerdictSearchNotFound
	}
	return xVerdictOther
}

// noteXVerdict applies one answer to identity id's refusal state. It returns
// the end of the rest it started, or zero.
func (c *XClients) noteXVerdict(id string, answer xVerdict, now time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	domain := c.identities[id]
	if domain == nil {
		return time.Time{}
	}
	r := &domain.refusal
	switch answer {
	case xVerdictLocked:
		if until := now.Add(xLockedRest); until.After(r.all) {
			r.all = until
			return until
		}
	case xVerdictAccountSuspended:
		if until := now.Add(xSearchRestMax); until.After(r.all) {
			r.all = until
			return until
		}
	case xVerdictSuspended:
		r.misses, r.rests = 0, xSearchRestDoublings()+1
		if until := now.Add(xSearchRestMax); until.After(r.search) {
			r.search = until
			return until
		}
	case xVerdictSearchNotFound:
		if r.misses++; r.misses < xSearchMisses {
			return time.Time{}
		}
		rest := xSearchRestBase << min(r.rests, xSearchRestDoublings())
		r.misses = 0
		r.rests++
		if until := now.Add(min(rest, xSearchRestMax)); until.After(r.search) {
			r.search = until
			return until
		}
	}
	return time.Time{}
}

// xSearchRestDoublings is how many times xSearchRestBase doubles before it
// reaches xSearchRestMax.
func xSearchRestDoublings() int {
	n := 0
	for xSearchRestBase<<n < xSearchRestMax {
		n++
	}
	return n
}

// noteXSearchServed ends identity id's search backoff: X answered one of its
// searches with data.
func (c *XClients) noteXSearchServed(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if domain := c.identities[id]; domain != nil {
		domain.refusal.misses, domain.refusal.rests = 0, 0
	}
}

// xRefusalLine is the node log line for a rest that answer started on
// account (local ID) with handle username. It names no session contents.
func xRefusalLine(account, username string, answer xVerdict, until time.Time) string {
	who := "x account " + account
	if username != "" {
		who += " (@" + username + ")"
	}
	at := until.UTC().Format("2006-01-02T15:04Z")
	switch answer {
	case xVerdictLocked:
		return who + ": X has locked this account (code 326; its owner unlocks it by signing in on x.com); it takes no X reads until " + at
	case xVerdictAccountSuspended:
		return who + ": X refuses reads from this account because it is suspended (code 64); it takes no X reads until " + at
	case xVerdictSuspended:
		return who + ": X refuses searches from this account because it treats it as suspended (LatestTabSrpDenySuspendedUsers); it takes no searches until " + at + " and keeps serving other X reads"
	default:
		return who + ": X answered its last " + strconv.Itoa(xSearchMisses) + " searches with HTTP 404, as it answers suspended accounts; it takes no searches until " + at + " and keeps serving other X reads"
	}
}
