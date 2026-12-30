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

type xVerdict int

const (
	xVerdictOther xVerdict = iota

	xVerdictSearchNotFound

	xVerdictSuspended

	xVerdictAccountSuspended

	xVerdictLocked
)

const (
	xRefusalPeek = 16 << 10

	xSearchMisses = 3

	xSearchRestBase = 30 * time.Minute
	xSearchRestMax  = 6 * time.Hour

	xLockedRest = time.Hour
)

type xRefusal struct {
	all, search time.Time

	misses, rests int
}

func (r *xRefusal) until(operation string) time.Time {
	at := r.all
	if operation == "SearchTimeline" && r.search.After(at) {
		at = r.search
	}
	return at
}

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

func xSearchRestDoublings() int {
	n := 0
	for xSearchRestBase<<n < xSearchRestMax {
		n++
	}
	return n
}

func (c *XClients) noteXSearchServed(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if domain := c.identities[id]; domain != nil {
		domain.refusal.misses, domain.refusal.rests = 0, 0
	}
}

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
