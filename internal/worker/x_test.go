package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/localfs"
	x "github.com/teslashibe/x-go"
)

func xResponse(r *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: r}
}
func xBootstrap(r *http.Request) (*http.Response, error) {
	body := `{"data":{"user":{"result":{"__typename":"User","rest_id":"12","legacy":{"screen_name":"fixture"}}}}}`
	if strings.HasSuffix(r.URL.Path, "/Viewer") {
		body = `{"data":{"viewer":{"user_results":{"result":{"rest_id":"12"}}}}}`
	}
	if !strings.Contains(r.URL.Path, "/i/api/graphql/") {
		return xResponse(r, 404, ""), nil
	}
	return xResponse(r, 200, body), nil
}
func xFixture(t *testing.T, request coordinator.XRequest) (config.Config, coordinator.Lease, xPlan) {
	t.Helper()

	t.Cleanup(func() {
		defaultXClients.Stop()
		defaultXClients.mu.Lock()
		defaultXClients.identities = nil
		defaultXClients.mu.Unlock()
	})
	ctx := context.Background()
	session := x.Session{AuthToken: "synthetic-auth", CT0: "synthetic-csrf"}
	var spec xSpec
	capture := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/UserByScreenName") || strings.HasSuffix(r.URL.Path, "/SearchTimeline") || strings.HasSuffix(r.URL.Path, "/TweetResultByRestId") || strings.HasSuffix(r.URL.Path, "/TweetDetail") {
			parts := strings.Split(r.URL.Path, "/")
			spec.Operation = parts[len(parts)-1]
			spec.QueryID = parts[len(parts)-2]
			v, e := uniqueJSON([]byte(r.URL.Query().Get("variables")))
			if e != nil {
				t.Fatal(e)
			}
			spec.Variables = v.(map[string]any)
			v, e = uniqueJSON([]byte(r.URL.Query().Get("features")))
			if e != nil {
				t.Fatal(e)
			}
			spec.Features = v.(map[string]any)
			return nil, errors.New("captured synthetic request, no network")
		}
		return xBootstrap(r)
	})
	client, e := session.NewClient(ctx, x.WithHTTPClient(&http.Client{Transport: capture}), x.WithRetry(1, time.Millisecond), x.WithMinRequestGap(0))
	if e != nil {
		t.Fatal(e)
	}
	switch request.Operation {
	case "profile":
		client.GetProfile(ctx, request.Username)
	case "post":
		client.GetTweet(ctx, request.PostID)
	case "thread":
		client.GetTweetDetail(ctx, request.PostID)
	case "search":
		client.SearchTweetsPage(ctx, request.Query, request.Count, "", x.WithSearchType(x.SearchLatest))
	}
	if spec.Operation == "" {
		t.Fatal("no operation captured")
	}
	_, pages, ok := xRequestPolicy(&request)
	if !ok {
		t.Fatal("invalid synthetic request")
	}
	plan := xPlan{Type: "x.read", ProofMode: "relay", ProofPolicy: xRelayPolicy, MaxAttempts: pages}
	for i := range pages {
		s := spec
		if i > 0 {
			source := i - 1
			s.CursorFrom = &source
		}
		plan.Exchanges = append(plan.Exchanges, s)
	}
	payload, _ := json.Marshal(plan)
	raw, _ := json.Marshal(request)
	dir := filepath.Join(t.TempDir(), "private")
	if e := localfs.EnsureDir(dir); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "session.json")
	sessionJSON, _ := json.Marshal(session)
	if e = localfs.WriteAtomic(path, sessionJSON, true); e != nil {
		t.Fatal(e)
	}
	c := config.Config{Profile: "standard", XSession: path, MaxInputBytes: 1024, InferenceTimeout: 10 * time.Second}
	l := coordinator.Lease{Version: coordinator.Version, ServiceType: "x_read", JobID: "synthetic-x", SignedJobID: "synthetic-commitment", Profile: c.Profile, InputSHA256: SHA(string(raw)), Attempt: "1", Fence: "f1", LeaseDeadline: time.Now().Add(time.Minute), SettlementDeadline: time.Now().Add(time.Minute), VerifierToken: strings.Repeat("ab", 32), XRequest: &request, XPayload: payload}
	return c, l, plan
}
func TestXPublicOperationsAndExactPagination(t *testing.T) {
	for _, request := range []coordinator.XRequest{{Operation: "profile", Username: "fixture"}, {Operation: "post", PostID: "20"}, {Operation: "thread", PostID: "20"}, {Operation: "search", Query: "bitcoin", Count: 20, Pages: 3}, {Operation: "search", Query: "bitcoin", Count: 20, Pages: coordinator.MaxXSearchPages}} {
		name := request.Operation
		if request.Pages > 0 {
			name = fmt.Sprintf("%s %d pages", name, request.Pages)
		}
		t.Run(name, func(t *testing.T) {
			c, l, plan := xFixture(t, request)
			proofs := 0
			proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != "x.com" || r.Method != "GET" {
					t.Error("wrong destination")
				}
				if !strings.Contains(r.Header.Get("Cookie"), "synthetic-auth") {
					t.Error("local session missing")
				}
				proofs++
				if request.Operation == "search" {
					cursor := r.URL.Query().Get("variables")
					if proofs > 1 && !strings.Contains(cursor, "cursor-") {
						t.Error("page did not follow proven response cursor")
					}
					body := `{"data":{"search_by_raw_query":{"search_timeline":{"timeline":{"instructions":[{"type":"TimelineAddEntries","entries":[{"entryId":"cursor-bottom-1","content":{"entryType":"TimelineTimelineCursor","cursorType":"Bottom","value":"cursor-` + string(rune('0'+proofs)) + `"}}]}]}}}}}`
					return xResponse(r, 200, body), nil
				}
				if request.Operation == "post" {
					return xResponse(r, 200, `{"data":{"tweetResult":{"result":{"__typename":"Tweet","rest_id":"20","legacy":{"id_str":"20","full_text":"synthetic post","user_id_str":"12"}}}}}`), nil
				}
				if request.Operation == "thread" {
					return xResponse(r, 200, `{"data":{"threaded_conversation_with_injections_v2":{"instructions":[{"type":"TimelineAddEntries","entries":[{"entryId":"tweet-20","content":{"itemContent":{"tweet_results":{"result":{"__typename":"Tweet","rest_id":"20","legacy":{"id_str":"20","full_text":"synthetic thread","user_id_str":"12"}}}}}}]}]}}}`), nil
				}
				return xBootstrap(r)
			})
			run := X{Config: c, Base: roundTripFunc(xBootstrap), Proof: proof}
			if request.Pages > 3 {

				clients := NewXClients()
				clients.log = io.Discard
				clients.minGap = 5 * time.Millisecond
				t.Cleanup(clients.Stop)
				run.Clients = clients
			}
			if code := run.Run(context.Background(), l); code != "" {
				t.Fatal("synthetic X job failed", code)
			}
			if proofs != len(plan.Exchanges) {
				t.Fatal("missing or repeated exchange")
			}
		})
	}
}

func TestXSearchPagesOneToTen(t *testing.T) {
	for pages := 0; pages <= coordinator.MaxXSearchPages+1; pages++ {
		_, exchanges, ok := xRequestPolicy(&coordinator.XRequest{Operation: "search", Query: "bitcoin", Count: 20, Pages: pages})
		if want := pages >= 1 && pages <= coordinator.MaxXSearchPages; ok != want || ok && exchanges != pages {
			t.Fatalf("%d pages: ok %v, %d exchanges", pages, ok, exchanges)
		}
	}
	c, ten, plan := xFixture(t, coordinator.XRequest{Operation: "search", Query: "bitcoin", Count: 20, Pages: coordinator.MaxXSearchPages})
	if got, _, code := validateXLease(c, ten); code != "" || len(got.Exchanges) != coordinator.MaxXSearchPages || got.MaxAttempts != coordinator.MaxXSearchPages {
		t.Fatal("ten-page lease refused", code)
	}
	withPlan := func(edit func(*xPlan)) coordinator.Lease {
		l, p := ten, plan
		p.Exchanges = append([]xSpec(nil), plan.Exchanges...)
		edit(&p)
		l.XPayload, _ = json.Marshal(p)
		return l
	}
	extra := plan.Exchanges[len(plan.Exchanges)-1]
	last := len(plan.Exchanges) - 1
	extra.CursorFrom = &last
	eleven := withPlan(func(p *xPlan) { p.Exchanges = append(p.Exchanges, extra); p.MaxAttempts++ })
	r := *ten.XRequest
	r.Pages = coordinator.MaxXSearchPages + 1
	raw, _ := json.Marshal(r)
	eleven.XRequest, eleven.InputSHA256 = &r, SHA(string(raw))
	for name, l := range map[string]coordinator.Lease{
		"eleven pages":           eleven,
		"a page short":           withPlan(func(p *xPlan) { p.Exchanges = p.Exchanges[:last]; p.MaxAttempts-- }),
		"a page more":            withPlan(func(p *xPlan) { p.Exchanges = append(p.Exchanges, extra); p.MaxAttempts++ }),
		"fewer attempts":         withPlan(func(p *xPlan) { p.MaxAttempts-- }),
		"a retry":                withPlan(func(p *xPlan) { p.MaxAttempts++ }),
		"tenth page out of turn": withPlan(func(p *xPlan) { n := 7; p.Exchanges[last].CursorFrom = &n }),
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			transport := roundTripFunc(func(*http.Request) (*http.Response, error) { calls.Add(1); return nil, errors.New("must not call") })
			if code := (X{Config: c, Base: transport, Proof: transport}).Run(context.Background(), l); code != "invalid_lease" || calls.Load() != 0 {
				t.Fatal("invalid ten-page work reached a transport", code, calls.Load())
			}
		})
	}
}

func TestXTenPageWireFixture(t *testing.T) {
	raw, e := os.ReadFile("../../api/fixtures/lease-x-pages10.json")
	if e != nil {
		t.Fatal(e)
	}
	var l coordinator.Lease
	if e = json.Unmarshal(raw, &l); e != nil {
		t.Fatal(e)
	}
	if l.XRequest == nil || l.XRequest.Pages != coordinator.MaxXSearchPages || !l.AcceptanceRequired || !l.LeaseDeadline.Equal(l.SettlementDeadline) {
		t.Fatal("fixture is not a ten-page community lease")
	}
	request, _ := json.Marshal(l.XRequest)
	var canonical any
	d := json.NewDecoder(bytes.NewReader(l.XPayload))
	d.UseNumber()
	if e = d.Decode(&canonical); e != nil {
		t.Fatal(e)
	}
	sorted, _ := json.Marshal(canonical)
	if SHA(string(request)) != l.InputSHA256 || SHA(string(sorted)) != l.RequestSHA256 {
		t.Fatal("fixture digests do not bind its request")
	}
	c, _, plan := xFixture(t, *l.XRequest)
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	if _, _, code := validateXLease(c, l); code != "" {
		t.Fatal("invalid pinned ten-page fixture", code)
	}
	expected, _ := json.Marshal(plan)
	a, e := uniqueJSON(l.XPayload)
	if e != nil {
		t.Fatal(e)
	}
	b, e := uniqueJSON(expected)
	if e != nil || !reflect.DeepEqual(a, b) {
		t.Fatal("ten-page X wire policy no longer matches pinned x-go")
	}
	if got := ProofSampleLimit(c, l); got != coordinator.MaxXSearchPages {
		t.Fatal("ten-page proof sample bound", got)
	}
	l.LeaseDeadline = time.Now().Add(298 * time.Second)
	l.SettlementDeadline = l.LeaseDeadline
	if _, deadline, code := validateXLease(c, l); code != "" || !deadline.Equal(l.LeaseDeadline.Add(-xReportMargin)) {
		t.Fatal("ten-page lease deadline", code, deadline)
	}
}

func TestXRejectedPoliciesNeverReachAnyTransport(t *testing.T) {
	c, original, _ := xFixture(t, coordinator.XRequest{Operation: "search", Query: "bitcoin", Count: 20, Pages: 2})
	cases := map[string]func(*coordinator.Lease){
		"hash":    func(l *coordinator.Lease) { l.InputSHA256 = SHA("other") },
		"service": func(l *coordinator.Lease) { l.ServiceType = "web" },
		"wrong policy": func(l *coordinator.Lease) {
			l.XPayload = json.RawMessage(`{"type":"x.read","proof_mode":"relay","proof_policy":"x-relay-v1","exchanges":[],"max_attempts":2}`)
		},
		"duplicated JSON": func(l *coordinator.Lease) { l.XPayload = json.RawMessage(`{"type":"x.read","type":"x.read"}`) },
		"missing proof mode": func(l *coordinator.Lease) {
			var p xPlan
			json.Unmarshal(l.XPayload, &p)
			p.ProofMode = ""
			l.XPayload, _ = json.Marshal(p)
		},
		"expired": func(l *coordinator.Lease) { l.LeaseDeadline = time.Now().Add(-time.Second) },
		"unbounded pages": func(l *coordinator.Lease) {
			r := *l.XRequest
			r.Pages = coordinator.MaxXSearchPages + 1
			l.XRequest = &r
		},
		"pages unlike the plan": func(l *coordinator.Lease) {
			r := *l.XRequest
			r.Pages = 3
			raw, _ := json.Marshal(r)
			l.XRequest, l.InputSHA256 = &r, SHA(string(raw))
		},
		"unrequested target": func(l *coordinator.Lease) {
			var p xPlan
			json.Unmarshal(l.XPayload, &p)
			p.Exchanges[0].Variables["rawQuery"] = "other"
			l.XPayload, _ = json.Marshal(p)
		},
		"future cursor": func(l *coordinator.Lease) {
			var p xPlan
			json.Unmarshal(l.XPayload, &p)
			n := 2
			p.Exchanges[1].CursorFrom = &n
			l.XPayload, _ = json.Marshal(p)
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			l := original
			edit(&l)
			var calls atomic.Int32
			transport := roundTripFunc(func(*http.Request) (*http.Response, error) { calls.Add(1); return nil, errors.New("must not call") })
			code := (X{Config: c, Base: transport, Proof: transport}).Run(context.Background(), l)
			if code == "" || calls.Load() != 0 {
				t.Fatal("invalid work reached provider")
			}
		})
	}
}
func TestXExactRequestFenceAndNoRetries(t *testing.T) {
	c, l, plan := xFixture(t, coordinator.XRequest{Operation: "profile", Username: "fixture"})
	var proofs atomic.Int32
	proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		proofs.Add(1)
		return xResponse(r, 429, `{"errors":[{"code":88,"message":"synthetic rate limit"}]}`), nil
	})
	if code := (X{Config: c, Base: roundTripFunc(xBootstrap), Proof: proof}).Run(context.Background(), l); code != "x_rate_limited" || proofs.Load() != 1 {
		t.Fatal("rate limited job retried or misclassified", code, proofs.Load())
	}
	board := &xSwitchboard{base: roundTripFunc(xBootstrap)}
	bound := withXBinding(context.Background(), &xBinding{specs: plan.Exchanges, proof: proof})
	s := plan.Exchanges[0]
	v, _ := json.Marshal(s.Variables)
	f, _ := json.Marshal(s.Features)
	query := url.Values{"variables": {string(v)}, "features": {string(f)}}
	path := "https://x.com/i/api/graphql/" + s.QueryID + "/" + s.Operation
	for _, bad := range []string{"https://other.example/i/api/graphql/q/UserByScreenName", path + "?" + query.Encode() + "&variables=%7B%7D", path + "?variables=%7B%22screen_name%22%3A%22other%22%7D&features=" + url.QueryEscape(string(f))} {
		r, _ := http.NewRequestWithContext(bound, "GET", bad, nil)
		if _, e := board.RoundTrip(r); e == nil {
			t.Fatal("accepted changed request")
		}
	}

	r, _ := http.NewRequest("GET", path+"?"+query.Encode(), nil)
	if _, e := board.RoundTrip(r); !errors.Is(e, errUnprovenXCall) {
		t.Fatal("unbound request reached a transport", e)
	}
	if proofs.Load() != 1 {
		t.Fatal("fenced request consumed another proof")
	}
}
func TestXCredentialsAndEmptyPaginationAreFailClosed(t *testing.T) {
	c, l, _ := xFixture(t, coordinator.XRequest{Operation: "search", Query: "bitcoin", Count: 20, Pages: 2})
	proofs := 0
	proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		proofs++
		return xResponse(r, 200, `{"data":{"search_by_raw_query":{"search_timeline":{"timeline":{"instructions":[]}}}}}`), nil
	})
	if code := (X{Config: c, Base: roundTripFunc(xBootstrap), Proof: proof}).Run(context.Background(), l); code != "x_incomplete" || proofs != 1 {
		t.Fatal("empty cursor claimed complete pagination", code, proofs)
	}
	if e := makeSessionPublic(c.XSession); e != nil {
		t.Fatal(e)
	}
	if code := (X{Config: c, Base: roundTripFunc(xBootstrap), Proof: proof}).Run(context.Background(), l); code != "auth_required" || proofs != 1 {
		t.Fatal("unsafe session used", code)
	}
	for _, secret := range []string{"secret\r\nInjected: header", "secret;other=cookie", strings.Repeat("x", 161)} {
		s := x.Session{AuthToken: "synthetic", CT0: secret}
		raw, _ := json.Marshal(s)
		makeSessionPrivate(c.XSession)
		localfs.WriteAtomic(c.XSession, raw, true)
		if XConfigured(c.XSession) {
			t.Fatal("accepted unsafe secret")
		}
	}
}

func TestXWireFixtureMatchesPinnedClientRequest(t *testing.T) {
	raw, e := os.ReadFile("../../api/fixtures/lease-x.json")
	if e != nil {
		t.Fatal(e)
	}
	var l coordinator.Lease
	if e = json.Unmarshal(raw, &l); e != nil {
		t.Fatal(e)
	}
	c, _, plan := xFixture(t, *l.XRequest)
	if _, _, code := validateXLease(c, l); code != "" {
		t.Fatal("invalid pinned fixture", code)
	}
	expected, _ := json.Marshal(plan)
	a, e := uniqueJSON(l.XPayload)
	if e != nil {
		t.Fatal(e)
	}
	b, e := uniqueJSON(expected)
	if e != nil || !reflect.DeepEqual(a, b) {
		t.Fatal("X wire policy no longer matches pinned x-go")
	}
}

func TestXRelayLeaseRequiresExactPolicy(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	raw, e := os.ReadFile("../../api/fixtures/lease-x.json")
	if e != nil {
		t.Fatal(e)
	}
	lease := func(mode, policy string) coordinator.Lease {
		var l coordinator.Lease
		if e := json.Unmarshal(raw, &l); e != nil {
			t.Fatal(e)
		}
		var payload map[string]any
		if e := json.Unmarshal(l.XPayload, &payload); e != nil {
			t.Fatal(e)
		}
		if mode == "" {
			delete(payload, "proof_mode")
		} else {
			payload["proof_mode"] = mode
		}
		if policy == "" {
			delete(payload, "proof_policy")
		} else {
			payload["proof_policy"] = policy
		}
		l.XPayload, _ = json.Marshal(payload)
		return l
	}
	base := lease("relay", xRelayPolicy)
	c, _, _ := xFixture(t, *base.XRequest)
	for _, tc := range []struct {
		mode, policy, code string
	}{
		{"relay", xRelayPolicy, ""},
		{"", "", "invalid_lease"},
		{"mpc", "", "invalid_lease"},
		{"mpc", xRelayPolicy, "invalid_lease"},
		{"relay", "", "invalid_lease"},
		{"relay", "x-relay-v2", "invalid_lease"},
		{"", xRelayPolicy, "invalid_lease"},
		{"proxy", "", "invalid_lease"},
		{"proxy", xRelayPolicy, "invalid_lease"},
	} {
		plan, _, code := validateXLease(c, lease(tc.mode, tc.policy))
		if code != tc.code {
			t.Fatalf("mode %q policy %q: code %q, want %q", tc.mode, tc.policy, code, tc.code)
		}
		if code == "" && !plan.validProof() {
			t.Fatalf("mode %q policy %q validated invalid proof", tc.mode, tc.policy)
		}
	}
}

func TestXTransportAndOfferCheckRequireRelayPolicy(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	c := config.Config{Prover: "p", Verifier: "v:1", VerifierCA: "/ca"}
	if got := xTransport(c, "t"); got.Prover != "p" || got.Verifier != "v:1" || got.VerifierCA != "/ca" || got.Token != "t" {
		t.Fatalf("unexpected transport %+v", got)
	}
	for _, tc := range []struct {
		payload string
		ok      bool
	}{
		{``, false},
		{`{"type":"x.read"}`, false},
		{`{"proof_mode":"none"}`, false},
		{`{"proof_mode":"relay","proof_policy":"x-relay-v1"}`, true},
		{`{"proof_mode":"relay"}`, false},
		{`{"proof_mode":"relay","proof_policy":"x-relay-v2"}`, false},
		{`{"proof_policy":"x-relay-v1"}`, false},
		{`not json`, false},
	} {
		if got := XOfferServable(c, json.RawMessage(tc.payload)); got != tc.ok {
			t.Fatalf("offer %q: servable %v, want %v", tc.payload, got, tc.ok)
		}
	}
}

func TestCaughtVerifierMisuseHaltsRelayNodeWide(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	ctx := context.Background()
	c := config.Config{Prover: "p", Verifier: "v:1"}
	relayOffer := json.RawMessage(`{"proof_mode":"relay","proof_policy":"x-relay-v1"}`)

	if code := xFailure(ctx, errors.New("prover: exit status 1: Error: verifier closed the connection")); code != "x_request_failed" || RelayHalted() {
		t.Fatalf("ordinary failure: code %q halted %v", code, RelayHalted())
	}
	if !XOfferServable(c, relayOffer) {
		t.Fatal("relay not served before any misuse")
	}

	wrapped := errors.New("prover: exit status 1: Error: " + relayMisuseMarker + ": the record it sealed was not this node's request")
	if code := xFailure(ctx, wrapped); code != "relay_misuse" {
		t.Fatalf("misuse classified as %q", code)
	}
	if !RelayHalted() {
		t.Fatal("misuse did not halt relay")
	}
	if XOfferServable(c, relayOffer) || XOfferServable(c, nil) {
		t.Fatal("offer accepted after a halt")
	}
	HaltRelay("again")
	if code := xFailure(ctx, errors.New("prover: timeout")); code != "x_request_failed" || !RelayHalted() {
		t.Fatalf("after second report: code %q halted %v", code, RelayHalted())
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	ResetRelayHaltForTests()
	if code := xFailure(cancelled, wrapped); code != "relay_misuse" || !RelayHalted() {
		t.Fatalf("misuse under an expired lease classified as %q, halted %v", code, RelayHalted())
	}
	if code := xFailure(cancelled, errors.New("prover: timeout")); code != "expired" {
		t.Fatalf("expired context classified as %q", code)
	}
	raw, e := os.ReadFile("../../api/fixtures/lease-x.json")
	if e != nil {
		t.Fatal(e)
	}
	var l coordinator.Lease
	if e := json.Unmarshal(raw, &l); e != nil {
		t.Fatal(e)
	}
	lc, _, _ := xFixture(t, *l.XRequest)
	if _, _, code := validateXLease(lc, l); code != "invalid_lease" {
		t.Fatalf("halted node validated a relay lease: %q", code)
	}
	ResetRelayHaltForTests()
	if _, _, code := validateXLease(lc, l); code != "" {
		t.Fatalf("relay lease refused with relay available: %q", code)
	}
}

func TestUnopenedRelaySessionsRestRelayAndResumeOnTheirOwn(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	ctx := context.Background()
	c := config.Config{Prover: "p", Verifier: "v:1"}
	relayOffer := json.RawMessage(`{"proof_mode":"relay","proof_policy":"x-relay-v1"}`)
	unopened := errors.New("prover: exit status 1: Error: " + relayUnopenedMarker + ": the verifier connection ended first: verifier connection ended")
	if strings.Contains(unopened.Error(), relayMisuseMarker) || strings.Contains(relayMisuseMarker, legacyRelayMisuseMarker) {
		t.Fatal("unopened and misuse texts overlap")
	}
	if code := xFailure(ctx, unopened); code != "execution_uncertain" || RelayPaused() {
		t.Fatalf("first unopened session: code %q paused %v", code, RelayPaused())
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if code := xFailure(cancelled, unopened); code != "execution_uncertain" || RelayPaused() || !XOfferServable(c, relayOffer) {
		t.Fatalf("second unopened session: code %q paused %v", code, RelayPaused())
	}
	if code := xFailure(ctx, unopened); code != "execution_uncertain" || RelayHalted() {
		t.Fatalf("third unopened session: code %q halted %v", code, RelayHalted())
	}
	until := RelayRestUntil()
	if left := time.Until(until); left <= relayRestFirst/2 || left > relayRestFirst || !RelayPaused() || RelayHaltReason() != "" {
		t.Fatalf("rest %v left, paused %v", left, RelayPaused())
	}
	if XOfferServable(c, relayOffer) {
		t.Fatal("rest admission")
	}
	xFailure(ctx, unopened)
	if !RelayRestUntil().Equal(until) || RelayHalted() {
		t.Fatal("a session during the rest changed it")
	}
	for _, end := range []time.Time{time.Now().Add(-time.Second), time.Now().Add(2 * relayRestFirst)} {
		relayRest.Lock()
		relayRest.until = end.Round(0)
		relayRest.Unlock()
		if !RelayRestUntil().IsZero() || RelayPaused() || !XOfferServable(c, relayOffer) {
			t.Fatalf("rest ending %v still held relay", end)
		}
	}
	want := relayRestFirst
	for range 6 {
		relayRest.Lock()
		relayRest.until = time.Now().Add(-time.Second).Round(0)
		relayRest.Unlock()
		want = min(2*want, relayRestMax)
		RestRelayForTests()
		if left := time.Until(RelayRestUntil()); left <= want-time.Minute/2 || left > want {
			t.Fatalf("repeated rest: %v left, want %v", left, want)
		}
	}
	relayRest.Lock()
	relayRest.until = time.Now().Add(-relayRestCalm - time.Second).Round(0)
	relayRest.Unlock()
	RestRelayForTests()
	if left := time.Until(RelayRestUntil()); left <= relayRestFirst/2 || left > relayRestFirst {
		t.Fatalf("rest after a calm hour: %v left", left)
	}
	ResetRelayHaltForTests()
	for range 10 {
		xFailure(ctx, unopened)
	}
	relayRest.Lock()
	relayRest.until = time.Now().Add(-time.Second).Round(0)
	relayRest.Unlock()
	xFailure(ctx, unopened)
	if RelayPaused() {
		t.Fatal("sessions from the last burst counted toward another rest")
	}
	ResetRelayHaltForTests()
	relayRest.Lock()
	old := time.Now().Add(-relayUnopenedWindow - time.Second).Round(0)
	relayRest.unopened = []time.Time{old, old}
	relayRest.Unlock()
	xFailure(ctx, unopened)
	if RelayPaused() {
		t.Fatal("sessions outside the window rested relay")
	}
}

func TestRolling24hUnopenedSessionsRestBelowSixAndHaltAtSix(t *testing.T) {
	t.Run("ten_minute_rest_below_six_then_permanent_halt_on_sixth", func(t *testing.T) {
		ResetRelayHaltForTests()
		t.Cleanup(ResetRelayHaltForTests)
		dir := filepath.Join(t.TempDir(), "state")
		if err := localfs.EnsureDir(dir); err != nil {
			t.Fatal(err)
		}
		if err := LoadRelayHalt(dir); err != nil {
			t.Fatal(err)
		}
		now := time.Now().Round(0)
		t0 := now.Add(-2 * time.Minute)
		noteRelayUnopenedAt(t0)
		noteRelayUnopenedAt(t0.Add(time.Minute))
		if RelayPaused() || RelayHalted() {
			t.Fatal("two unopened sessions rested or halted relay")
		}
		noteRelayUnopenedAt(now)
		if RelayHalted() || RelayRestUntil().IsZero() {
			t.Fatalf("third unopened session in 10m: halted %v rest %v", RelayHalted(), RelayRestUntil())
		}
		noteRelayUnopenedAt(now.Add(10 * time.Second))
		relayRest.Lock()
		dayCount := len(relayRest.unopenedDay)
		relayRest.until = now.Add(-time.Second)
		relayRest.Unlock()
		if dayCount != 4 || RelayHalted() {
			t.Fatalf("session during rest did not count toward 24h window: count %d halted %v", dayCount, RelayHalted())
		}
		noteRelayUnopenedAt(now.Add(20 * time.Second))
		if RelayHalted() {
			t.Fatal("five unopened sessions within 24h halted relay early")
		}
		noteRelayUnopenedAt(now.Add(30 * time.Second))
		if !RelayHalted() || RelayHaltReason() != relayUnopenedHaltText {
			t.Fatalf("sixth unopened session within 24h: halted %v reason %q", RelayHalted(), RelayHaltReason())
		}
		raw, err := os.ReadFile(filepath.Join(dir, RelayHaltFile))
		if err != nil || string(raw) != relayUnopenedHaltText+"\n" {
			t.Fatalf("halt marker not persisted: %q %v", raw, err)
		}
	})

	t.Run("spaced_across_24h_without_10m_rest_halts_on_sixth_and_expires_after_24h", func(t *testing.T) {
		ResetRelayHaltForTests()
		t.Cleanup(ResetRelayHaltForTests)
		t0 := time.Now().Add(-30 * time.Hour).Round(0)
		for i := range 5 {
			noteRelayUnopenedAt(t0.Add(time.Duration(i) * 3 * time.Hour))
			if RelayPaused() || RelayHalted() {
				t.Fatalf("session %d spaced 3h apart paused or halted relay", i+1)
			}
		}
		noteRelayUnopenedAt(t0.Add(24*time.Hour + time.Second))
		if RelayHalted() {
			t.Fatal("expired 24h entry still counted toward sixth unopened session")
		}
		noteRelayUnopenedAt(t0.Add(25 * time.Hour))
		if !RelayHalted() || RelayHaltReason() != relayUnopenedHaltText {
			t.Fatalf("sixth session in rolling 24h did not halt: halted %v reason %q", RelayHalted(), RelayHaltReason())
		}
	})
}

func TestRelayJobsDuringARestAndRelayReadsTheDeadlineStops(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	c, relay, _ := xFixture(t, coordinator.XRequest{Operation: "profile", Username: "fixture"})
	clients := NewXClients()
	clients.log = io.Discard
	clients.minGap = 5 * time.Millisecond
	t.Cleanup(clients.Stop)
	var proofs atomic.Int32
	answer := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		proofs.Add(1)
		return xBootstrap(r)
	})
	run := func(proof http.RoundTripper, l coordinator.Lease) string {
		return X{Config: c, Base: roundTripFunc(xBootstrap), Proof: proof, Clients: clients}.Run(context.Background(), l)
	}
	unopened := func() int {
		relayRest.Lock()
		defer relayRest.Unlock()
		return len(relayRest.unopened)
	}
	RestRelayForTests()
	if code := run(answer, relay); code != "service_unavailable" || proofs.Load() != 0 {
		t.Fatalf("relay job during a rest: code %q, %d proofs", code, proofs.Load())
	}
	ResetRelayHaltForTests()
	if code := run(answer, relay); code != "" || proofs.Load() != 1 {
		t.Fatalf("relay job after the rest: code %q, %d proofs", code, proofs.Load())
	}
	stopped := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, errors.New("prover: signal: killed: ")
	})
	short := relay
	short.LeaseDeadline = time.Now().Add(xReportMargin + time.Second)
	if code := run(stopped, short); code != "execution_uncertain" || unopened() != 1 || RelayHalted() {
		t.Fatalf("relay read stopped by the deadline: code %q, %d unopened", code, unopened())
	}
}

func TestLegacyHelperTextIsReadForWhatItProved(t *testing.T) {
	t.Cleanup(ResetRelayHaltForTests)
	for _, tc := range []struct{ ending, code string }{
		{"the session ended before it opened the request record: verifier connection ended", "execution_uncertain"},
		{"it ended the session before it opened the request record", "execution_uncertain"},
		{"it did not open the request record", "execution_uncertain"},
		{"malformed record opening", "relay_misuse"},
		{"the record it sealed was not this node's request", "relay_misuse"},
		{"its key does not open the request record", "relay_misuse"},
	} {
		cause := "Error: " + legacyRelayMisuseMarker + ": " + tc.ending
		ResetRelayHaltForTests()
		if code := xFailure(context.Background(), errors.New("prover: exit status 1: "+cause)); code != tc.code || RelayHalted() != (tc.code == "relay_misuse") {
			t.Fatalf("X %q: code %q halted %v", tc.ending, code, RelayHalted())
		}
		ResetRelayHaltForTests()
		if code := webFailureCode(context.Background(), cause, "fetch_failed"); code != tc.code || RelayHalted() != (tc.code == "relay_misuse") {
			t.Fatalf("web %q: code %q halted %v", tc.ending, code, RelayHalted())
		}
	}
}

func TestLoadRelayHaltClearsLegacyMarkersOnly(t *testing.T) {
	for _, tc := range []struct {
		content string
		halted  bool
	}{
		{legacyRelayMisuseMarker + "\n", false},
		{relayMisuseMarker + "\n", true},
		{"synthetic failure\n", true},
	} {
		ResetRelayHaltForTests()
		t.Cleanup(ResetRelayHaltForTests)
		dir := filepath.Join(t.TempDir(), "state")
		if err := localfs.EnsureDir(dir); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(dir, RelayHaltFile)
		if err := localfs.WriteAtomic(marker, []byte(tc.content), true); err != nil {
			t.Fatal(err)
		}
		if err := LoadRelayHalt(dir); err != nil {
			t.Fatal(err)
		}
		_, statErr := os.Lstat(marker)
		if RelayHalted() != tc.halted || os.IsNotExist(statErr) == tc.halted {
			t.Fatalf("%q: halted %v, marker error %v", tc.content, RelayHalted(), statErr)
		}
		if tc.halted && RelayHaltReason() != strings.TrimSpace(tc.content) {
			t.Fatalf("%q: reason %q", tc.content, RelayHaltReason())
		}
	}

	ResetRelayHaltForTests()
	dir := filepath.Join(t.TempDir(), "state")
	if err := localfs.EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := localfs.WriteAtomic(filepath.Join(dir, RelayHaltFile), []byte(legacyRelayMisuseMarker+"\n"), true); err != nil {
		t.Fatal(err)
	}
	if err := LoadRelayHalt(dir); err != nil || RelayHalted() {
		t.Fatal("legacy marker kept relay halted", err)
	}
	if code := xFailure(context.Background(), errors.New("Error: "+relayMisuseMarker+": the record it sealed was not this node's request")); code != "relay_misuse" || !RelayHalted() {
		t.Fatal("misuse after a cleared marker", code)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, RelayHaltFile)); err != nil || string(raw) != relayMisuseMarker+"\n" {
		t.Fatalf("new halt not saved: %q, %v", raw, err)
	}
}

func TestLegacyMarkerThatCannotBeRemovedDoesNotHalt(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory this user cannot remove files from")
	}
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	dir := filepath.Join(t.TempDir(), "state")
	if err := localfs.EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, RelayHaltFile)
	if err := localfs.WriteAtomic(marker, []byte(legacyRelayMisuseMarker+"\n"), true); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if err := LoadRelayHalt(dir); err != nil || RelayHalted() || RelayHaltReason() != "" {
		t.Fatal("legacy marker halted relay", err, RelayHaltReason())
	}
	if _, err := os.Lstat(marker); err != nil {
		t.Fatal("marker removed from a read-only directory", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ResetRelayHaltForTests()
	if err := LoadRelayHalt(dir); err != nil || RelayHalted() {
		t.Fatal(err)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("the next start left the legacy marker", err)
	}
}

func TestRelayResumeClearsLiveAdmissionAndNewFailureRelatches(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	dir := filepath.Join(t.TempDir(), "state")
	if err := localfs.EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := LoadRelayHalt(dir); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, RelayHaltFile)
	c := config.Config{}
	offer := json.RawMessage(`{"proof_mode":"relay","proof_policy":"x-relay-v1"}`)
	HaltRelay("first synthetic failure")
	if XOfferServable(c, offer) {
		t.Fatal("relay admission stayed open after a halt")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if !XOfferServable(c, offer) || RelayHaltReason() != "" {
		t.Fatal("operator removal did not clear live relay admission")
	}
	HaltRelay("second synthetic failure")
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}

	HaltRelay("third synthetic failure")
	if !RelayHalted() || XOfferServable(c, offer) {
		t.Fatal("an earlier resume cleared a new failure")
	}
	raw, err := os.ReadFile(marker)
	if err != nil || string(raw) != "third synthetic failure\n" {
		t.Fatalf("new halt was not saved: %q, %v", raw, err)
	}
}

func TestRelayHaltRefreshFailsClosed(t *testing.T) {
	for _, failure := range []string{"write failed", "marker replaced", "state missing"} {
		t.Run(failure, func(t *testing.T) {
			ResetRelayHaltForTests()
			t.Cleanup(ResetRelayHaltForTests)
			dir := filepath.Join(t.TempDir(), "state")
			if err := localfs.EnsureDir(dir); err != nil {
				t.Fatal(err)
			}
			if err := LoadRelayHalt(dir); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(dir, RelayHaltFile)
			if failure == "write failed" {
				if err := os.Mkdir(marker, 0700); err != nil {
					t.Fatal(err)
				}
			}
			HaltRelay("synthetic failure")
			switch failure {
			case "write failed":
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}
			case "marker replaced":
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(marker, 0700); err != nil {
					t.Fatal(err)
				}
			case "state missing":
				if err := os.Rename(dir, dir+"-moved"); err != nil {
					t.Fatal(err)
				}
			}
			if !RelayHalted() || RelayHaltReason() != "synthetic failure" {
				t.Fatal("filesystem failure cleared the live relay halt")
			}
		})
	}
}

func TestTypedXQuotaCarriesOnlyCooldownIntoLocalScheduler(t *testing.T) {
	observed := time.Duration(0)
	w := X{Config: config.Config{AccountCooldown: func(wait time.Duration) { observed = wait }}}
	if code := w.failure(context.Background(), &x.RateLimitError{Wait: 2 * time.Hour}); code != "x_rate_limited" || observed != 2*time.Hour {
		t.Fatal("authoritative quota duration lost", code, observed)
	}
	observed = 0
	if code := w.failure(context.Background(), errors.New("private error with rate limit words")); code != "x_request_failed" || observed != 0 {
		t.Fatal("raw error drove account scheduler")
	}
}

func TestXSearchRunsToItsLeaseNotTheInferenceTimeout(t *testing.T) {
	c, l, plan := xFixture(t, coordinator.XRequest{Operation: "search", Query: "bitcoin", Count: 20, Pages: 3})
	c.InferenceTimeout = 300 * time.Millisecond
	var proofs atomic.Int32
	proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		n := proofs.Add(1)
		time.Sleep(200 * time.Millisecond)
		body := `{"data":{"search_by_raw_query":{"search_timeline":{"timeline":{"instructions":[{"type":"TimelineAddEntries","entries":[{"entryId":"cursor-bottom-1","content":{"entryType":"TimelineTimelineCursor","cursorType":"Bottom","value":"cursor-` + string(rune('0'+n)) + `"}}]}]}}}}}`
		return xResponse(r, 200, body), nil
	})
	clients := NewXClients()
	clients.log = io.Discard
	clients.minGap = 5 * time.Millisecond
	t.Cleanup(clients.Stop)
	c.LocalAccountID = "fixture-account"
	run := X{Config: c, Base: &xFakeX{}, Proof: proof, Clients: clients}
	if code := run.Run(context.Background(), l); code != "" || int(proofs.Load()) != len(plan.Exchanges) {
		t.Fatal("paced search inside its lease returned", code, proofs.Load())
	}
	late := l
	late.LeaseDeadline = time.Now().Add(xReportMargin - time.Second)
	late.SettlementDeadline = late.LeaseDeadline
	if code := run.Run(context.Background(), late); code != "expired" || int(proofs.Load()) != len(plan.Exchanges) {
		t.Fatal("lease without room for its report returned", code, proofs.Load())
	}
	_, deadline, code := validateXLease(c, l)
	if want := l.LeaseDeadline.Add(-xReportMargin); code != "" || !deadline.Equal(want) {
		t.Fatal("x_read deadline", deadline, code, "want", want)
	}
}
