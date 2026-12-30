package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/diagnostics"
	"github.com/teslashibe/scarlett-node/internal/localfs"
	x "github.com/teslashibe/x-go"
)

type X struct {
	Config  config.Config
	Base    http.RoundTripper
	Proof   http.RoundTripper
	Clients *XClients
}
type xSpec struct {
	Operation    string         `json:"operation"`
	QueryID      string         `json:"query_id"`
	Variables    map[string]any `json:"variables"`
	Features     map[string]any `json:"features"`
	FieldToggles map[string]any `json:"field_toggles,omitempty"`
	CursorFrom   *int           `json:"cursor_from,omitempty"`
}
type xPlan struct {
	Type        string  `json:"type"`
	Exchanges   []xSpec `json:"exchanges"`
	MaxAttempts int     `json:"max_attempts"`
	ProofMode   string  `json:"proof_mode,omitempty"`
	ProofPolicy string  `json:"proof_policy,omitempty"`
}

const xRelayPolicy = "x-relay-v1"

func xTransport(c config.Config, token string) XTransport {
	return XTransport{Prover: c.Prover, Verifier: c.Verifier, VerifierCA: c.VerifierCA, PlaintextFixture: c.VerifierPlaintextFixture, Token: token, Proxy: xProxyFor(c.XEgressProxy, c.LocalAccountID)}
}

func XOfferServable(_ config.Config, payload json.RawMessage) bool {
	if RelayPaused() || len(payload) == 0 {
		return false
	}
	var plan struct {
		ProofMode   string `json:"proof_mode"`
		ProofPolicy string `json:"proof_policy"`
	}
	if json.Unmarshal(payload, &plan) != nil {
		return false
	}
	return xPlan{ProofMode: plan.ProofMode, ProofPolicy: plan.ProofPolicy}.validProof()
}

func (p xPlan) validProof() bool {
	return p.ProofMode == "relay" && p.ProofPolicy == xRelayPolicy && !RelayHalted()
}

const relayMisuseMarker = "verifier sealed a request this node did not authorize"

const legacyRelayMisuseMarker = "verifier misused this node's X session"

var legacyRelayUnopened = []string{
	"the session ended before it opened the request record",
	"it ended the session before it opened the request record",
	"it did not open the request record",
}

func relayVerdict(cause string) (misuse, unopened bool) {
	switch {
	case strings.Contains(cause, relayMisuseMarker):
		return true, false
	case strings.Contains(cause, relayUnopenedMarker):
		return false, true
	case strings.Contains(cause, legacyRelayMisuseMarker):
		for _, ending := range legacyRelayUnopened {
			if strings.Contains(cause, legacyRelayMisuseMarker+": "+ending) {
				return false, true
			}
		}
		return true, false
	}
	return false, false
}

const relayUnopenedMarker = "verifier did not open this node's request record"

const (
	relayUnopenedLimit     = 3
	relayUnopenedWindow    = 10 * time.Minute
	relayUnopenedHaltLimit = 6
	relayUnopenedHaltSpan  = 24 * time.Hour
	relayUnopenedHaltText  = "verifier repeatedly failed to open this node's request records"
	relayRestFirst         = time.Minute
	relayRestMax           = 10 * time.Minute
	relayRestCalm          = time.Hour
)

var relayRest struct {
	sync.Mutex
	unopened    []time.Time
	unopenedDay []time.Time
	until       time.Time
	length      time.Duration
}

func noteRelayUnopened() {
	noteRelayUnopenedAt(time.Now().Round(0))
}

func noteRelayUnopenedAt(now time.Time) {
	now = now.Round(0)
	if RelayHalted() {
		return
	}
	relayRest.Lock()
	if relayRestingLocked(now) {
		relayRest.Unlock()
		return
	}
	day := relayRest.unopenedDay[:0]
	for _, at := range relayRest.unopenedDay {
		if age := now.Sub(at); age >= 0 && age < relayUnopenedHaltSpan {
			day = append(day, at)
		}
	}
	relayRest.unopenedDay = append(day, now)
	if len(relayRest.unopenedDay) >= relayUnopenedHaltLimit {
		relayRest.unopened, relayRest.unopenedDay, relayRest.until, relayRest.length = nil, nil, time.Time{}, 0
		relayRest.Unlock()
		HaltRelay(relayUnopenedHaltText)
		return
	}
	recent := relayRest.unopened[:0]
	for _, at := range relayRest.unopened {
		if age := now.Sub(at); age >= 0 && age < relayUnopenedWindow {
			recent = append(recent, at)
		}
	}
	relayRest.unopened = append(recent, now)
	if len(relayRest.unopened) < relayUnopenedLimit {
		relayRest.Unlock()
		return
	}
	until, rest := startRelayRestLocked(now)
	relayRest.Unlock()
	fmt.Fprintf(os.Stderr, "keyed relay resting until %s (%s): %d relay sessions within %s ended before the verifier opened this node's request; it resumes on its own\n", until.UTC().Format(time.RFC3339), rest, relayUnopenedLimit, relayUnopenedWindow)
}

func startRelayRestLocked(now time.Time) (time.Time, time.Duration) {
	rest := relayRestFirst
	if since := now.Sub(relayRest.until); relayRest.length > 0 && since >= 0 && since < relayRestCalm {
		rest = min(2*relayRest.length, relayRestMax)
	}
	relayRest.until, relayRest.length, relayRest.unopened = now.Add(rest), rest, nil
	return relayRest.until, rest
}

func relayRestingLocked(now time.Time) bool {
	left := relayRest.until.Sub(now)
	return left > 0 && left <= relayRest.length
}

func RelayRestUntil() time.Time {
	relayRest.Lock()
	defer relayRest.Unlock()
	if !relayRestingLocked(time.Now().Round(0)) {
		return time.Time{}
	}
	return relayRest.until
}

func RelayPaused() bool {
	return RelayHalted() || !RelayRestUntil().IsZero()
}

var relayHalt struct {
	sync.Mutex
	halted   bool
	reason   string
	at       time.Time
	file     string
	recorded bool
}

const RelayHaltFile = "relay-halt"

func LoadRelayHalt(dir string) error {
	path := filepath.Join(dir, RelayHaltFile)
	raw, err := os.ReadFile(path)
	relayHalt.Lock()
	defer relayHalt.Unlock()
	relayHalt.file = path
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(raw)) == legacyRelayMisuseMarker {
		const cleared = "keyed relay halt from an earlier release cleared: a session that ended before the verifier opened this node's request no longer halts the node"
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			fmt.Fprintln(os.Stderr, cleared+"; its marker could not be removed and is tried again at the next start:", err)
		} else if err := localfs.SyncDir(dir); err != nil {
			fmt.Fprintln(os.Stderr, cleared+"; the state directory could not be synced:", err)
		} else {
			fmt.Fprintln(os.Stderr, cleared)
		}
		return nil
	}
	relayHalt.halted = true
	relayHalt.recorded = true
	relayHalt.reason = strings.TrimSpace(string(raw))
	fmt.Fprintf(os.Stderr, "keyed relay stays halted from an earlier run (%s); run `scarlett-node relay-resume` once the verifier has been checked\n", relayHalt.reason)
	return nil
}

func HaltRelay(reason string) {
	relayHalt.Lock()
	defer relayHalt.Unlock()

	refreshRelayHaltLocked()
	first := !relayHalt.halted
	relayHalt.halted, relayHalt.reason, relayHalt.at = true, reason, time.Now()
	file := relayHalt.file
	if !first {
		return
	}
	relayHalt.recorded = false
	fmt.Fprintf(os.Stderr, "ALERT keyed relay halted: %s — this node serves no more relay jobs until `scarlett-node relay-resume`; investigate the verifier first\n", reason)
	if file != "" {

		if err := localfs.WriteAtomic(file, []byte(reason+"\n"), true); err != nil {
			fmt.Fprintln(os.Stderr, "keyed relay halt could not be recorded:", err)
		} else {
			relayHalt.recorded = true
		}
	}
}

func refreshRelayHaltLocked() {
	if !relayHalt.halted || !relayHalt.recorded || relayHalt.file == "" {
		return
	}
	if _, err := os.Lstat(relayHalt.file); !os.IsNotExist(err) {
		return
	}
	if localfs.CheckDir(filepath.Dir(relayHalt.file)) != nil {
		return
	}
	relayHalt.halted, relayHalt.reason, relayHalt.at, relayHalt.recorded = false, "", time.Time{}, false
	fmt.Fprintln(os.Stderr, "keyed relay resumed by the operator")
}

func RelayHaltReason() string {
	relayHalt.Lock()
	defer relayHalt.Unlock()
	refreshRelayHaltLocked()
	if !relayHalt.halted {
		return ""
	}
	return relayHalt.reason
}

func RelayHalted() bool {
	relayHalt.Lock()
	defer relayHalt.Unlock()
	refreshRelayHaltLocked()
	return relayHalt.halted
}

func RestRelayForTests() {
	now := time.Now().Round(0)
	relayRest.Lock()
	defer relayRest.Unlock()
	if !relayRestingLocked(now) {
		startRelayRestLocked(now)
	}
}

func ResetRelayHaltForTests() {
	relayHalt.Lock()
	relayHalt.halted, relayHalt.reason, relayHalt.at, relayHalt.file = false, "", time.Time{}, ""
	relayHalt.recorded = false
	relayHalt.Unlock()
	relayRest.Lock()
	relayRest.unopened, relayRest.unopenedDay, relayRest.until, relayRest.length = nil, nil, time.Time{}, 0
	relayRest.Unlock()
}

func privateBytes(path string) ([]byte, error) {
	f, e := localfs.OpenPrivate(path)
	if e != nil {
		return nil, errors.New("local provider credential file unavailable")
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || info.Size() > 8192 {
		return nil, errors.New("provider credential file must be private, regular and bounded")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 8193))
	if e != nil || len(raw) > 8192 {
		return nil, errors.New("provider credential file unreadable")
	}
	return raw, nil
}
func decodePrivateJSON(raw []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid local provider credentials")
	}
	return nil
}
func safeSecret(s string, max int, required bool) bool {
	if len(s) > max || required && s == "" {
		return false
	}
	for _, b := range []byte(s) {
		if b < 33 || b > 126 || strings.ContainsRune(";=\\\"", rune(b)) {
			return false
		}
	}
	return true
}
func XConfigured(path string) bool { _, _, err := readXSession(path); return err == nil }

func XSessionStamp(path string) string {
	_, stamp, err := readXSession(path)
	if err != nil {
		return ""
	}
	return stamp
}

func readXSession(path string) (x.Session, string, error) {
	var session x.Session
	raw, e := privateBytes(path)
	if e != nil {
		return session, "", e
	}
	if e := decodePrivateJSON(raw, &session); e != nil {
		return session, "", e
	}

	if session.Validate() != nil || session.Proxy != "" && !validStoredProxy(session.Proxy) || !safeSecret(session.AuthToken, 64, true) || !safeSecret(session.CT0, 160, true) || !safeSecret(session.KDT, 64, false) || len(session.Twid) > 64 || strings.ContainsAny(session.Twid, "\r\n;") || len(session.UserAgent) > 512 || strings.ContainsAny(session.UserAgent, "\r\n") {
		return x.Session{}, "", errors.New("invalid or unsupported X session")
	}
	return session, SHA(string(raw)), nil
}

func uniqueJSON(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(int) (any, error)
	value = func(depth int) (any, error) {
		if depth > 16 {
			return nil, errors.New("JSON nesting too deep")
		}
		token, e := d.Token()
		if e != nil {
			return nil, e
		}
		switch t := token.(type) {
		case json.Delim:
			if t == '{' {
				m := map[string]any{}
				for d.More() {
					k, e := d.Token()
					if e != nil {
						return nil, e
					}
					key, ok := k.(string)
					if !ok {
						return nil, errors.New("invalid JSON key")
					}
					if _, exists := m[key]; exists {
						return nil, errors.New("duplicate JSON key")
					}
					v, e := value(depth + 1)
					if e != nil {
						return nil, e
					}
					m[key] = v
				}
				_, e = d.Token()
				return m, e
			}
			if t == '[' {
				a := []any{}
				for d.More() {
					v, e := value(depth + 1)
					if e != nil {
						return nil, e
					}
					a = append(a, v)
				}
				_, e = d.Token()
				return a, e
			}
			return nil, errors.New("invalid JSON delimiter")
		case json.Number:
			if _, e := strconv.ParseInt(string(t), 10, 64); e != nil {
				if _, e := strconv.ParseUint(string(t), 10, 64); e != nil {
					return nil, errors.New("non-integer JSON number")
				}
			}
			return t, nil
		default:
			return token, nil
		}
	}
	v, e := value(0)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, errors.New("trailing JSON")
	}
	return v, nil
}
func validID(id string, max int) bool {
	if len(id) == 0 || len(id) > max {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}
func xRequestPolicy(r *coordinator.XRequest) (string, int, bool) {
	if r == nil {
		return "", 0, false
	}
	switch r.Operation {
	case "search":
		return "SearchTimeline", r.Pages, utf8.ValidString(r.Query) && r.Query == strings.TrimSpace(r.Query) && len(r.Query) > 0 && len(r.Query) <= 256 && r.Username == "" && r.PostID == "" && r.Count >= 1 && r.Count <= 20 && r.Pages >= 1 && r.Pages <= coordinator.MaxXSearchPages
	case "profile":
		return "UserByScreenName", 1, validID(r.Username, 15) && !strings.Contains(r.Username, "-") && r.Query == "" && r.PostID == "" && r.Count == 0 && r.Pages == 0
	case "post", "thread":
		n, e := strconv.ParseUint(r.PostID, 10, 64)
		ok := e == nil && n > 0 && len(r.PostID) <= 20 && r.Query == "" && r.Username == "" && r.Count == 0 && r.Pages == 0
		if r.Operation == "post" {
			return "TweetResultByRestId", 1, ok
		}
		return "TweetDetail", 1, ok
	}
	return "", 0, false
}
func validateXLease(c config.Config, l coordinator.Lease) (xPlan, time.Time, string) {
	var plan xPlan
	op, pages, ok := xRequestPolicy(l.XRequest)
	request, e := json.Marshal(l.XRequest)
	if !ok || e != nil || l.ServiceType != "x_read" || l.Version != coordinator.Version || l.JobID == "" || l.SignedJobID == "" || l.Attempt == "" || l.Fence == "" || l.Profile != c.Profile || SHA(string(request)) != l.InputSHA256 || len(request) > c.MaxInputBytes || len(l.XPayload) == 0 || len(l.XPayload) > 65536 || len(l.VerifierToken) != 64 || !isHex(l.VerifierToken) {
		return plan, time.Time{}, "invalid_lease"
	}
	if _, e := uniqueJSON(l.XPayload); e != nil {
		return plan, time.Time{}, "invalid_lease"
	}
	d := json.NewDecoder(bytes.NewReader(l.XPayload))
	d.UseNumber()
	d.DisallowUnknownFields()
	if d.Decode(&plan) != nil || plan.Type != "x.read" || len(plan.Exchanges) != pages || plan.MaxAttempts != pages {
		return plan, time.Time{}, "invalid_lease"
	}
	if !plan.validProof() {
		return plan, time.Time{}, "invalid_lease"
	}
	for i, s := range plan.Exchanges {
		if s.Operation != op || !validID(s.QueryID, 64) || s.Variables == nil || s.Features == nil || i == 0 && s.CursorFrom != nil || i > 0 && (s.CursorFrom == nil || *s.CursorFrom != i-1) {
			return plan, time.Time{}, "invalid_lease"
		}
		if _, ok := s.Variables["cursor"]; ok {
			return plan, time.Time{}, "invalid_lease"
		}
		if i > 0 && !reflect.DeepEqual(s.Variables, plan.Exchanges[0].Variables) {
			return plan, time.Time{}, "invalid_lease"
		}
		switch op {
		case "SearchTimeline":
			if s.Variables["rawQuery"] != l.XRequest.Query || s.Variables["count"] != json.Number(strconv.Itoa(l.XRequest.Count)) || s.Variables["product"] != "Latest" {
				return plan, time.Time{}, "invalid_lease"
			}
		case "UserByScreenName":
			if s.Variables["screen_name"] != l.XRequest.Username {
				return plan, time.Time{}, "invalid_lease"
			}
		case "TweetResultByRestId":
			if s.Variables["tweetId"] != l.XRequest.PostID {
				return plan, time.Time{}, "invalid_lease"
			}
		case "TweetDetail":
			if s.Variables["focalTweetId"] != l.XRequest.PostID {
				return plan, time.Time{}, "invalid_lease"
			}
		}
	}
	now := time.Now()
	deadline := l.LeaseDeadline
	if !deadline.After(now) || !l.SettlementDeadline.After(now) {
		return plan, time.Time{}, "expired"
	}
	if l.SettlementDeadline.Before(deadline) {
		deadline = l.SettlementDeadline
	}

	deadline = deadline.Add(-xReportMargin)
	if !deadline.After(now) {
		return plan, time.Time{}, "expired"
	}
	return plan, deadline, ""
}

const xReportMargin = 15 * time.Second

func (w X) Run(ctx context.Context, l coordinator.Lease) string {
	plan, deadline, code := validateXLease(w.Config, l)
	if code != "" {
		return code
	}
	if !RelayRestUntil().IsZero() {
		return "service_unavailable"
	}
	ids := map[string]string{}
	for _, s := range plan.Exchanges {
		if previous, ok := ids[s.Operation]; ok && previous != s.QueryID {
			return "invalid_lease"
		}
		ids[s.Operation] = s.QueryID
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if w.Config.ExpectedXStamp != "" && XSessionStamp(w.Config.XSession) != w.Config.ExpectedXStamp {
		return "auth_required"
	}
	clients := w.Clients
	if clients == nil {
		clients = defaultXClients
	}
	account := clients.account(w.Config, w.Config.LocalAccountID, w.Config.XSession, w.Base)
	proof := w.Proof
	if proof == nil {
		proof = xTransport(w.Config, l.VerifierToken)
	}
	warm, releaseIdentity, e := account.acquireJob(ctx, ids, false)
	if e != nil {
		return w.failure(ctx, e)
	}
	defer releaseIdentity()
	account.noteJob()
	if !w.expectedIdentity(warm) {
		return "auth_required"
	}

	eligibility := warm.client.NextEligibility(time.Now(), XGraphQLOperation(l.XRequest.Operation))
	if wait := time.Until(eligibility.At); wait > 0 && (eligibility.Reason == "spread" || eligibility.Reason == "reset") {
		if wait >= time.Until(deadline) {
			return w.limitedEligibility(eligibility)
		}
		if warm.exhausted() > 0 {

			endWait := diagnostics.Start(ctx, "quota_wait", 0)
			select {
			case <-ctx.Done():
				endWait("cancelled")
				return w.limitedEligibility(eligibility)
			case <-time.After(wait):
				endWait("success")
			}
		}
	}
	var stageGap time.Duration
	if w.Config.XMinGap > clients.gap() {
		stageGap = w.Config.XMinGap
	}
	for attempt := 0; ; attempt++ {
		binding := &xBinding{specs: plan.Exchanges, proof: proof, warm: warm, stageGap: stageGap}
		code, e = w.read(withXBinding(ctx, binding), warm.client, *l.XRequest)
		if e == nil && code == "" && binding.proven() != len(plan.Exchanges) {
			code = "x_incomplete"
		}
		account.observeRead(warm, l.XRequest.Operation, binding, e == nil && code == "")
		noteXRefusal(clients, account, warm, l.XRequest.Operation, binding.lastVerdict(), e == nil && code == "")
		if w.Config.ObserveXOutcome != nil {
			outcomeCode := code
			if outcomeCode == "" && errors.Is(e, x.ErrRateLimited) {
				outcomeCode = "x_rate_limited"
			}
			w.Config.ObserveXOutcome(l.XRequest.Operation, xOutcomeVerdict(binding.lastVerdict(), e == nil && code == "", outcomeCode), binding.proven())
		}
		if e == nil {
			return code
		}

		if attempt == 0 && binding.wasStale() && binding.proven() == 0 {
			if warm, e = account.acquire(ctx, ids, true); e == nil {
				if !w.expectedIdentity(warm) {
					return "auth_required"
				}
				continue
			}
			return w.failure(ctx, e)
		}
		if xAuthFailure(e) {
			account.drop(warm)
		} else if ctx.Err() != nil && binding.idle() {

			if reset := warm.exhausted(); reset > 0 {
				return w.limitedEligibility(warm.client.NextEligibility(time.Now(), XGraphQLOperation(l.XRequest.Operation)))
			}
			account.replace(warm)
		} else if ctx.Err() != nil {
			if misuse, unopened := relayVerdict(e.Error()); !misuse && !unopened {
				noteRelayUnopened()
				return "execution_uncertain"
			}
		}
		return w.failure(ctx, e)
	}
}

func xOutcomeVerdict(verdict xVerdict, served bool, code string) string {
	switch verdict {
	case xVerdictAccountSuspended:
		return "suspended_64"
	case xVerdictLocked:
		return "locked_326"
	case xVerdictSuspended:
		return "search_gate_suspended"
	case xVerdictSearchNotFound:
		return "search_404"
	}
	if code == "x_rate_limited" {
		return "rate_limited"
	}
	if served {
		return "served"
	}
	return "failed"
}

func noteXRefusal(clients *XClients, account *xAccount, warm *xWarm, operation string, answer xVerdict, served bool) {
	id := warm.identity.ID
	if id == "" {
		return
	}
	if until := clients.noteXVerdict(id, answer, time.Now()); !until.IsZero() {
		account.logf("%s", xRefusalLine(account.id, warm.identity.Username, answer, until))
		return
	}
	if served && operation == "search" && answer == xVerdictOther {
		clients.noteXSearchServed(id)
	}
}

func (w X) expectedIdentity(warm *xWarm) bool {
	return warm != nil && warm.stamp == XSessionStamp(w.Config.XSession) &&
		(w.Config.ExpectedXStamp == "" || warm.stamp == w.Config.ExpectedXStamp) &&
		(w.Config.ExpectedXIdentity == "" || warm.identity.ID == w.Config.ExpectedXIdentity)
}

func (w X) limited(reset time.Duration) string {
	if w.Config.AccountCooldown != nil {
		w.Config.AccountCooldown(reset)
	}
	return "x_rate_limited"
}

func (w X) limitedEligibility(eligibility x.Eligibility) string {
	if eligibility.Authoritative && w.Config.AccountQuotaReset != nil {
		w.Config.AccountQuotaReset(eligibility.Quota.Reset)
		return "x_rate_limited"
	}
	return w.limited(eligibility.Quota.ResetIn())
}

func (w X) read(ctx context.Context, client *x.Client, request coordinator.XRequest) (string, error) {
	var e error
	switch request.Operation {
	case "profile":
		ctx = withXExchange(ctx, 1)
		end := diagnostics.Start(ctx, "page_wall", 1)
		_, e = client.GetProfile(ctx, request.Username)
		end(diagnosticOutcome(ctx, e))
	case "post":
		ctx = withXExchange(ctx, 1)
		end := diagnostics.Start(ctx, "page_wall", 1)
		_, e = client.GetTweet(ctx, request.PostID)
		end(diagnosticOutcome(ctx, e))
	case "thread":
		ctx = withXExchange(ctx, 1)
		end := diagnostics.Start(ctx, "page_wall", 1)
		_, e = client.GetTweetDetail(ctx, request.PostID)
		end(diagnosticOutcome(ctx, e))
	case "search":
		cursor := ""
		for i := 0; i < request.Pages; i++ {
			var page x.TweetPage
			pageCtx := withXExchange(ctx, i+1)
			end := diagnostics.Start(pageCtx, "page_wall", i+1)
			page, e = client.SearchTweetsPage(pageCtx, request.Query, request.Count, cursor, x.WithSearchType(x.SearchLatest))
			end(diagnosticOutcome(pageCtx, e))
			if e != nil {
				break
			}
			if i+1 < request.Pages && page.NextCursor == "" {
				return "x_incomplete", nil
			}
			cursor = page.NextCursor
		}
	}

	return "", e
}
func xFailure(ctx context.Context, e error) string {

	var misuse, unopened bool
	if e != nil {
		misuse, unopened = relayVerdict(e.Error())
	}
	if misuse {
		HaltRelay(relayMisuseMarker)
		return "relay_misuse"
	}

	if unopened {
		noteRelayUnopened()
		return "execution_uncertain"
	}
	if ctx.Err() != nil {
		return "expired"
	}
	if errors.Is(e, errUnprovenXCall) {
		return "invalid_lease"
	}
	if errors.Is(e, x.ErrRateLimited) {
		return "x_rate_limited"
	}
	if xAuthFailure(e) || errors.Is(e, errXSession) {
		return "auth_required"
	}
	return "x_request_failed"
}

func xAuthFailure(e error) bool {
	return (errors.Is(e, x.ErrUnauthorized) || errors.Is(e, x.ErrInvalidAuth)) && !errors.Is(e, x.ErrRequestFailed)
}

func (w X) failure(ctx context.Context, e error) string {
	var limited *x.RateLimitError
	if errors.As(e, &limited) {
		if !limited.Reset.IsZero() && w.Config.AccountQuotaReset != nil {
			w.Config.AccountQuotaReset(limited.Reset)
		} else if w.Config.AccountCooldown != nil {
			w.Config.AccountCooldown(limited.Wait)
		}
	}
	return xFailure(ctx, e)
}
