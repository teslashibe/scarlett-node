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

// X serves x_read leases. Base carries the unproven bootstrap fetches of
// client construction (nil: http.DefaultTransport); Proof replaces the
// per-lease proving transport in tests; Clients is the warm client cache
// (nil: DefaultXClients).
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

// xRelayPolicy is the only relay policy this node knows. Under it the
// verifier, not the node, holds the TLS session keys for the X connection.
const xRelayPolicy = "x-relay-v1"

// xTransport is the proving transport a validated plan asks for.
func xTransport(c config.Config, plan xPlan, token string) XTransport {
	relay, ok := plan.relay(c)
	return XTransport{Prover: c.Prover, Verifier: c.Verifier, VerifierCA: c.VerifierCA, PlaintextFixture: c.VerifierPlaintextFixture, Token: token, Relay: relay && ok, Proxy: xProxyFor(c.XEgressProxy, c.LocalAccountID)}
}

// XOfferServable reports whether this node could serve an x_read offer's
// proof mode, from the payload the offer carries. It lets the node decline
// before funded acceptance instead of burning the job afterwards. An offer
// without a payload cannot be judged yet and passes.
func XOfferServable(c config.Config, payload json.RawMessage) bool {
	if len(payload) == 0 {
		return true
	}
	var plan struct {
		ProofMode   string `json:"proof_mode"`
		ProofPolicy string `json:"proof_policy"`
	}
	if json.Unmarshal(payload, &plan) != nil {
		return false
	}
	relay, ok := xPlan{ProofMode: plan.ProofMode, ProofPolicy: plan.ProofPolicy}.relay(c)
	return ok && !(relay && RelayPaused())
}

// relay reports whether the plan asks for a keyed relay proof, and whether
// its proof mode and policy are a pair this node may serve.
func (p xPlan) relay(c config.Config) (relay, ok bool) {
	switch {
	case (p.ProofMode == "" || p.ProofMode == "mpc") && p.ProofPolicy == "":
		return false, true
	case p.ProofMode == "relay" && p.ProofPolicy == xRelayPolicy:
		// The operator must have opted in: this mode changes who could read
		// the session cookie, so a coordinator cannot select it alone. A node
		// that has caught its verifier misusing the session serves no more
		// relay until an operator resumes it. A relay rest is not checked
		// here: it declines offers (XOfferServable) and jobs that start
		// during it (X.Run), while a job already running finishes.
		return true, c.XRelay && !RelayHalted()
	}
	return false, false
}

// relayMisuseMarker is how a caught verifier misuse arrives from the relay
// helper's stderr. It must match relay::node::MISUSE in prover/src/relay/node.rs.
const relayMisuseMarker = "verifier sealed a request this node did not authorize"

// legacyRelayMisuseMarker is the halt text releases through 0.1.19 wrote.
// They also wrote it when a session merely ended before the verifier opened
// the node's request record, which is what every observed case was.
const legacyRelayMisuseMarker = "verifier misused this node's X session"

// legacyRelayUnopened are the endings a relay helper from 0.1.19 or earlier
// put after legacyRelayMisuseMarker for a session that ended before the
// verifier opened the record. Its other endings were proof of misuse.
var legacyRelayUnopened = []string{
	"the session ended before it opened the request record",
	"it ended the session before it opened the request record",
	"it did not open the request record",
}

// relayVerdict reads what a relay helper's error says about the verifier's
// handling of the node's request record: misuse it proved, or a session that
// ended before the verifier opened the record. A helper from an older
// release than the node, run through SCARLETT_PROVER, said both under the
// legacy text; its ending tells them apart.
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

// relayUnopenedMarker is how a session that ended after the node's request
// record went out, but before the verifier opened it, arrives from the relay
// helper. It must match relay::node::UNOPENED in prover/src/relay/node.rs.
// It is not misuse: a verifier that timed the session out, a dropped
// connection or a machine that slept ends a session the same way.
const relayUnopenedMarker = "verifier did not open this node's request record"

// A node that sees relayUnopenedLimit unopened sessions within
// relayUnopenedWindow rests keyed relay, then resumes on its own. The first
// rest is relayRestFirst, about what a verifier restart that drops the
// sessions in flight should cost; a rest that starts within relayRestCalm of
// the last one ending is twice as long as that one, up to relayRestMax.
const (
	relayUnopenedLimit  = 3
	relayUnopenedWindow = 10 * time.Minute
	relayRestFirst      = time.Minute
	relayRestMax        = 10 * time.Minute
	relayRestCalm       = time.Hour
)

// relayRest throttles keyed relay, X and web alike, after unopened sessions.
// Times are wall-clock readings (monotonic stripped): a machine that slept
// through the rest has served it.
var relayRest struct {
	sync.Mutex
	unopened []time.Time
	until    time.Time
	length   time.Duration // of the latest rest
}

// noteRelayUnopened counts one unopened session and starts a rest when it
// makes relayUnopenedLimit within relayUnopenedWindow. A session that ends
// during a rest is not counted: it was already running when the rest began,
// as part of whatever started it, so it must not count toward the next one.
func noteRelayUnopened() {
	now := time.Now().Round(0)
	relayRest.Lock()
	defer relayRest.Unlock()
	if relayRestingLocked(now) {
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
		return
	}
	rest := relayRestFirst
	if since := now.Sub(relayRest.until); relayRest.length > 0 && since >= 0 && since < relayRestCalm {
		rest = min(2*relayRest.length, relayRestMax)
	}
	relayRest.until, relayRest.length, relayRest.unopened = now.Add(rest), rest, nil
	fmt.Fprintf(os.Stderr, "keyed relay resting until %s (%s): %d relay sessions within %s ended before the verifier opened this node's request; it resumes on its own\n", relayRest.until.UTC().Format(time.RFC3339), rest, relayUnopenedLimit, relayUnopenedWindow)
}

// relayRestingLocked also ends a rest whose end is further off than the whole
// rest, which only a wall clock set back can cause.
func relayRestingLocked(now time.Time) bool {
	left := relayRest.until.Sub(now)
	return left > 0 && left <= relayRest.length
}

// RelayRestUntil is when the current relay rest ends, or zero when keyed
// relay is not resting.
func RelayRestUntil() time.Time {
	relayRest.Lock()
	defer relayRest.Unlock()
	if !relayRestingLocked(time.Now().Round(0)) {
		return time.Time{}
	}
	return relayRest.until
}

// RelayPaused reports whether this node takes no new keyed-relay work now:
// halted after a caught misuse, or resting after unopened sessions.
func RelayPaused() bool {
	return RelayHalted() || !RelayRestUntil().IsZero()
}

// relayHalt latches the first time this node catches its verifier sealing
// something other than the node's own request. It is a node-wide stop, not a
// per-account one: every account routes through the single operator-run
// verifier, so a misuse implicates the verifier, not the account. The node
// keeps serving MPC-TLS and offers no more keyed relay until an operator
// investigates and resumes it — deliberately sticky, because this is a trust
// break the operator should see, not a transient error to retry past.
var relayHalt struct {
	sync.Mutex
	halted bool
	reason string
	at     time.Time
	// file, when set, makes the halt durable: it is written on halt and read
	// at startup, so a restart (the desktop app restarts the node on its own)
	// cannot quietly re-arm relay. `scarlett-node relay-resume` removes it.
	file     string
	recorded bool // Absence is a resume only after this halt was saved successfully.
}

// RelayHaltFile is the marker's name inside the node's state directory.
const RelayHaltFile = "relay-halt"

// LoadRelayHalt makes the halt durable under dir and restores one left by an
// earlier run. A marker with the legacy text never halts: it proved no
// misuse, so it is removed, and one that cannot be removed yet is left for
// the next start. Call once at startup, before any heartbeat.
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

// HaltRelay stops this node from offering or accepting keyed-relay work and
// prints one alert line. Safe to call repeatedly; only the first halts and alerts.
func HaltRelay(reason string) {
	relayHalt.Lock()
	defer relayHalt.Unlock()
	// A new failure after the operator removed the earlier marker must publish
	// a new halt, even if no heartbeat has observed that resume yet.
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
		// Best effort: the in-memory halt holds for this run regardless.
		if err := localfs.WriteAtomic(file, []byte(reason+"\n"), true); err != nil {
			fmt.Fprintln(os.Stderr, "keyed relay halt could not be recorded:", err)
		} else {
			relayHalt.recorded = true
		}
	}
}

// refreshRelayHaltLocked observes the operator's relay-resume command without
// restarting the node. Holding the latch lock through publication and this
// check prevents a reader seeing the gap before a new marker is written.
// A failed write, an unreadable marker or a missing state directory keeps the
// halt: none proves that the operator removed a saved marker.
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

// RelayHaltReason is the recorded reason, or empty when relay is not halted.
func RelayHaltReason() string {
	relayHalt.Lock()
	defer relayHalt.Unlock()
	refreshRelayHaltLocked()
	if !relayHalt.halted {
		return ""
	}
	return relayHalt.reason
}

// RelayHalted reports whether a caught verifier misuse has stopped relay on
// this node. MPC-TLS X reads are unaffected.
func RelayHalted() bool {
	relayHalt.Lock()
	defer relayHalt.Unlock()
	refreshRelayHaltLocked()
	return relayHalt.halted
}

// RestRelayForTests starts a relay rest now, as unopened sessions do.
func RestRelayForTests() {
	for range relayUnopenedLimit {
		noteRelayUnopened()
	}
}

// ResetRelayHaltForTests clears the latch, forgets the marker path and ends
// any relay rest. The only runtime reset of a halt is the operator's
// `scarlett-node relay-resume`; a rest ends on its own.
func ResetRelayHaltForTests() {
	relayHalt.Lock()
	relayHalt.halted, relayHalt.reason, relayHalt.at, relayHalt.file = false, "", time.Time{}, ""
	relayHalt.recorded = false
	relayHalt.Unlock()
	relayRest.Lock()
	relayRest.unopened, relayRest.until, relayRest.length = nil, time.Time{}, 0
	relayRest.Unlock()
}

// privateBytes reads a small private credential file; its callers never log
// the content. Errors carry no content either.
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

// XSessionStamp returns the private, locally valid session content fingerprint.
// An empty stamp means the session cannot be used. Never log the fingerprint.
func XSessionStamp(path string) string {
	_, stamp, err := readXSession(path)
	if err != nil {
		return ""
	}
	return stamp
}

// readXSession reads and checks a session file. The stamp is the SHA-256 of
// the file's content: a warm client built from one stamp is dropped when the
// file no longer hashes to it. The hash reveals nothing about the content and
// is never logged.
func readXSession(path string) (x.Session, string, error) {
	var session x.Session
	raw, e := privateBytes(path)
	if e != nil {
		return session, "", e
	}
	if e := decodePrivateJSON(raw, &session); e != nil {
		return session, "", e
	}
	// A stored session proxy is login affinity only; the node's prove-aware
	// switchboard ignores it (xclient.go construct) and routes via the
	// configured X egress proxy. Any valid http(s) URL is accepted so a
	// proxied login can be saved; anything else stays invalid.
	if session.Validate() != nil || session.Proxy != "" && !validStoredProxy(session.Proxy) || !safeSecret(session.AuthToken, 64, true) || !safeSecret(session.CT0, 160, true) || !safeSecret(session.KDT, 64, false) || len(session.Twid) > 64 || strings.ContainsAny(session.Twid, "\r\n;") || len(session.UserAgent) > 512 || strings.ContainsAny(session.UserAgent, "\r\n") {
		return x.Session{}, "", errors.New("invalid or unsupported X session")
	}
	return session, SHA(string(raw)), nil
}

// Unique integer JSON matches the verifier policy and rejects ambiguous keys.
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
	if !ok || e != nil || l.ServiceType != "x_read" || l.Version != coordinator.Version || l.JobID == "" || l.SignedJobID == "" || l.Attempt == "" || l.Fence == "" || l.Profile != c.Profile || SHA(string(request)) != l.InputSHA256 || len(request) > c.MaxInputBytes || l.ModelID != "" || l.Prompt != "" || l.MaxInputTokens != 0 || l.MaxOutputTokens != 0 || len(l.CodexPayload) != 0 || len(l.XPayload) == 0 || len(l.XPayload) > 65536 || len(l.VerifierToken) != 64 || !isHex(l.VerifierToken) {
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
	if _, ok := plan.relay(c); !ok {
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
	// An x_read job is paced by X's quota, not bounded by a provider
	// response time: it may use the whole lease except the time its proven
	// report and the coordinator's verifier read need to land before the
	// deadline. Work that cannot leave that margin spends no X quota.
	deadline = deadline.Add(-xReportMargin)
	if !deadline.After(now) {
		return plan, time.Time{}, "expired"
	}
	return plan, deadline, ""
}

// xReportMargin is the part of an x_read lease kept for after the last page:
// the journal writes, the proven report, the coordinator's inline verifier
// read and, when that read is busy, one tick of its ten-second proof
// reconciler. It also covers clock skew: ValidOffer refuses an offer whose
// deadline is more than its OfferLifetime plus OfferClockSkew (5 s) past the
// node's clock, so a node that accepted work lags the coordinator by at most
// that much. It is the same for every page count: a ten-page search's longer
// deadline is for its pages, not its report.
const xReportMargin = 15 * time.Second

// Run serves one x_read lease on the account's warm client (see XClients).
// The lease is validated first, and acquire checks the session file before
// building, so invalid work never builds a client. A job waits for a build
// only when no usable client exists: the background has not built one yet
// (or its build failed), or the lease pins a query ID the client was not
// built with.
func (w X) Run(ctx context.Context, l coordinator.Lease) string {
	plan, deadline, code := validateXLease(w.Config, l)
	if code != "" {
		return code
	}
	// Whether this job's reads go over keyed relay, as xTransport decides.
	relay, ok := plan.relay(w.Config)
	relayed := relay && ok
	// A relay job that starts while relay rests was accepted during the rest
	// or just before it began, such as an offer that carried no payload to
	// judge. It spends nothing: no read goes out.
	if relayed && !RelayRestUntil().IsZero() {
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
		proof = xTransport(w.Config, plan, l.VerifierToken)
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
	// X's last reported quota on this account makes x-go hold the next read
	// back. When that wait cannot fit in the lease, the job would only burn its
	// deadline and leave its reserved slot behind: rest the account instead,
	// before any proof is spent.
	eligibility := warm.client.NextEligibility(time.Now(), XGraphQLOperation(l.XRequest.Operation))
	if wait := time.Until(eligibility.At); wait > 0 && (eligibility.Reason == "spread" || eligibility.Reason == "reset") {
		if wait >= time.Until(deadline) {
			return w.limitedEligibility(eligibility)
		}
		if warm.exhausted() > 0 {
			// The reset fits in the lease. x-go would let the read through before
			// it, so the node waits here.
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
		// The client built its request with another query ID than the lease
		// pins, so the switchboard refused it before any proof was spent.
		// Build once with the lease's override and try again.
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
			// The job ended while x-go held its read back. When X's quota is used
			// up the client is kept, because a replacement would forget that, and
			// the account rests until the reset. Otherwise the slot the job
			// reserved stays on the shared client, which is replaced.
			if reset := warm.exhausted(); reset > 0 {
				return w.limitedEligibility(warm.client.NextEligibility(time.Now(), XGraphQLOperation(l.XRequest.Operation)))
			}
			account.replace(warm)
		} else if relayed && ctx.Err() != nil {
			// The job ended while a relay read was with the helper, which was
			// stopped before it could say how its session went. The request may
			// have reached X with the account's cookie, so it is not run again
			// on its own, and it counts toward a relay rest as an unopened
			// session does.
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

// noteXRefusal applies what the job's last proven answer said about its
// account (xrefusal.go) and logs the rest it starts. A search X answered with
// data ends the identity's search backoff.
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

// limited is a job that cannot be served before X's quota window resets: the
// account rests until then.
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

// read performs the lease's reads on client; ctx carries the job binding.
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
	// The coordinator reads the verifier's own response copies; none are submitted.
	return "", e
}
func xFailure(ctx context.Context, e error) string {
	// The relay helper caught the verifier sealing something other than this
	// node's own request. The request has already gone out; what the node can
	// still do is refuse to be used that way again and make the operator look.
	// That holds even when the lease has meanwhile expired.
	var misuse, unopened bool
	if e != nil {
		misuse, unopened = relayVerdict(e.Error())
	}
	if misuse {
		HaltRelay(relayMisuseMarker)
		return "relay_misuse"
	}
	// The session ended before the verifier opened the request record. The
	// request went out with the account's cookie, so the read must not run
	// again on its own; enough of these rest relay for a while.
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

// xAuthFailure reports whether X refused the session. x-go wraps any failure
// of its validation read as ErrUnauthorized, including a transport failure
// (ErrRequestFailed); that one is not X refusing the session and must not
// park the account until its session file changes.
func xAuthFailure(e error) bool {
	return (errors.Is(e, x.ErrUnauthorized) || errors.Is(e, x.ErrInvalidAuth)) && !errors.Is(e, x.ErrRequestFailed)
}

// Only a typed rate-limit observation affects scheduling. Raw provider errors
// and response headers never enter local status or coordinator reports.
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
