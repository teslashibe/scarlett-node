package worker

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/teslashibe/scarlett-node/internal/coordinator"
	x "github.com/teslashibe/x-go"
)

// X's answers as the production verifier recorded them on Dec 3-4, 2026: the
// search gate a suspended account gets now and then instead of its usual 404,
// and a locked account's answer to a search.
const (
	xSuspendedSearchBody  = `{"data":{"search_by_raw_query":{"search_timeline":{}}},"errors":[{"extensions":{"kind":"Validation","name":"InvalidArgument","source":"Client"},"kind":"Validation","locations":[{"column":7,"line":4}],"message":"InvalidArgument: ProductDisabled: Closed gate stopped execution of the pipeline (LatestTabSrpDenySuspendedUsers)","name":"InvalidArgument","path":["search_by_raw_query","search_timeline","timeline"],"source":"Client"}]}`
	xAccountSuspendedBody = `{"errors":[{"code":64,"message":"Your account is suspended and is not permitted to access this feature."}]}`
	xLockedBody           = `{"data":{},"errors":[{"bounce":{"bounce_location":"https://twitter.com/account/access","sub_error_code":0},"code":326,"extensions":{"bounce":{"bounce_location":"https://twitter.com/account/access","sub_error_code":0},"code":326,"kind":"Permissions","name":"AuthorizationError","source":"Client"},"kind":"Permissions","locations":[{"column":3,"line":2}],"message":"Authorization: Denied by access control: To protect our users from spam and other malicious activity, this account is temporarily locked. Please log in to https://twitter.com to unlock your account.","name":"AuthorizationError","path":["search_by_raw_query"],"source":"Client"}]}`
	xSearchDataBody       = `{"data":{"search_by_raw_query":{"search_timeline":{"timeline":{"instructions":[{"type":"TimelineAddEntries","entries":[{"entryId":"cursor-bottom-1","content":{"entryType":"TimelineTimelineCursor","cursorType":"Bottom","value":"cursor-1"}}]}]}}}}}`
)

func TestXVerdictFromAnswers(t *testing.T) {
	for _, tc := range []struct {
		name, operation string
		status          int
		body            string
		want            xVerdict
	}{
		{"search 404", "SearchTimeline", 404, "", xVerdictSearchNotFound},
		{"profile 404 is about the profile", "UserByScreenName", 404, "", xVerdictOther},
		{"suspended search gate", "SearchTimeline", 200, xSuspendedSearchBody, xVerdictSuspended},
		{"the gate text on another read", "TweetResultByRestId", 200, xSuspendedSearchBody, xVerdictOther},
		{"code 64 on search", "SearchTimeline", 403, xAccountSuspendedBody, xVerdictAccountSuspended},
		{"code 64 on a post read", "TweetResultByRestId", 403, xAccountSuspendedBody, xVerdictAccountSuspended},
		{"string code 64 in extensions", "SearchTimeline", 403, `{"errors":[{"extensions":{"code":"64"},"message":"suspended"}]}`, xVerdictAccountSuspended},
		{"locked on search", "SearchTimeline", 200, xLockedBody, xVerdictLocked},
		{"locked on a post read", "TweetResultByRestId", 403, xLockedBody, xVerdictLocked},
		{"search with data", "SearchTimeline", 200, xSearchDataBody, xVerdictOther},
		{"rate limit", "SearchTimeline", 429, `{"errors":[{"code":88,"message":"Rate limit exceeded"}]}`, xVerdictOther},
		{"not JSON", "SearchTimeline", 200, "<html>", xVerdictOther},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := xVerdictFrom(tc.operation, tc.status, []byte(tc.body)); got != tc.want {
				t.Fatalf("verdict %d, want %d", got, tc.want)
			}
		})
	}
}

// Tapping an answer never changes what x-go reads, and a large answer is
// never taken for a refusal.
func TestXAnswerTapLeavesTheAnswerWhole(t *testing.T) {
	for _, body := range []string{"", xLockedBody, strings.Repeat("x", xRefusalPeek), `{"errors":[{"code":326}],"pad":"` + strings.Repeat("x", 2*xRefusalPeek) + `"}`} {
		resp := xResponse(nil, 200, body)
		tap := tapXAnswer("SearchTimeline", resp)
		got, err := io.ReadAll(resp.Body)
		if err != nil || string(got) != body {
			t.Fatalf("body changed: %d bytes read of %d, %v", len(got), len(body), err)
		}
		if body == xLockedBody {
			if tap.verdict() != xVerdictLocked {
				t.Fatal("small locked answer not seen", tap.verdict())
			}
		} else if tap.verdict() != xVerdictOther {
			t.Fatalf("%d-byte answer read as %d", len(body), tap.verdict())
		}
	}
	if tap := tapXAnswer("SearchTimeline", xResponse(nil, 404, strings.Repeat("x", 2*xRefusalPeek))); tap != nil {
		io.Copy(io.Discard, tap)
		if tap.verdict() != xVerdictSearchNotFound {
			t.Fatal("a large 404 lost its status", tap.verdict())
		}
	}
	var none *xAnswerTap
	if none.verdict() != xVerdictOther || tapXAnswer("SearchTimeline", nil) != nil {
		t.Fatal("a missing answer has a verdict")
	}
}

func xRefusalClients(t *testing.T) *XClients {
	t.Helper()
	clients := NewXClients()
	clients.identities = map[string]*xIdentityDomain{"12": {pacing: &x.RequestPacing{}, accounts: map[*xAccount]bool{}}}
	return clients
}

func TestXSearchNotFoundBacksOffAndDataEndsIt(t *testing.T) {
	clients := xRefusalClients(t)
	now := time.Now()
	for _, want := range []time.Duration{30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 6 * time.Hour, 6 * time.Hour} {
		for i := 1; i < xSearchMisses; i++ {
			if until := clients.noteXVerdict("12", xVerdictSearchNotFound, now); !until.IsZero() {
				t.Fatal("rest before", xSearchMisses, "404s in a row")
			}
		}
		until := clients.noteXVerdict("12", xVerdictSearchNotFound, now)
		if until.Sub(now) != want {
			t.Fatalf("rest %v, want %v", until.Sub(now), want)
		}
		if got := clients.NextEligibility("12", "search", now); !got.Equal(until) {
			t.Fatal("search not held until the rest ends", got, until)
		}
		for _, op := range []string{"post", "profile", "thread", ""} {
			if got := clients.NextEligibility("12", op, now); got.After(now) {
				t.Fatal("a search rest held", op)
			}
		}
		// The next rest starts once this one is over.
		now = until
	}
	clients.noteXSearchServed("12")
	for i := 0; i < xSearchMisses; i++ {
		clients.noteXVerdict("12", xVerdictSearchNotFound, now)
	}
	if got := clients.NextEligibility("12", "search", now); got.Sub(now) != xSearchRestBase {
		t.Fatal("a served search did not end the backoff", got.Sub(now))
	}
	if !clients.noteXVerdict("unknown", xVerdictLocked, now).IsZero() {
		t.Fatal("an identity without a domain got a rest")
	}
}

func TestXSuspendedAndLockedRests(t *testing.T) {
	clients := xRefusalClients(t)
	now := time.Now()
	if until := clients.noteXVerdict("12", xVerdictSuspended, now); until.Sub(now) != xSearchRestMax {
		t.Fatal("suspended gate rest", until.Sub(now))
	}
	if got := clients.NextEligibility("12", "post", now); got.After(now) {
		t.Fatal("suspended gate held post reads")
	}
	// Once X has said suspended, the next 404s rest search for the longest time.
	later := now.Add(xSearchRestMax)
	for i := 0; i < xSearchMisses; i++ {
		clients.noteXVerdict("12", xVerdictSearchNotFound, later)
	}
	if got := clients.NextEligibility("12", "search", later); got.Sub(later) != xSearchRestMax {
		t.Fatal("404s after the gate rest for", got.Sub(later))
	}
	if !clients.noteXVerdict("12", xVerdictOther, later).IsZero() {
		t.Fatal("an ordinary answer started a rest")
	}
	locked := xRefusalClients(t)
	until := locked.noteXVerdict("12", xVerdictLocked, now)
	if until.Sub(now) != xLockedRest {
		t.Fatal("locked rest", until.Sub(now))
	}
	for _, op := range []string{"search", "post", "profile", "thread", ""} {
		if got := locked.NextEligibility("12", op, now); !got.Equal(until) {
			t.Fatal("locked account not held for", op)
		}
	}
}

// End to end on a job: a search X answers with 404 fails as before, and the
// third in a row rests the identity's search, keeps its other reads and logs
// one line that names the local account and no secret.
func TestXSearchJobsRestSearchAfterRepeated404s(t *testing.T) {
	c, l, _ := xFixture(t, coordinator.XRequest{Operation: "search", Query: "bitcoin", Count: 20, Pages: 1})
	c.LocalAccountID = "agent1"
	clients := NewXClients()
	var log strings.Builder
	clients.log = &log
	clients.minGap = 5 * time.Millisecond
	t.Cleanup(clients.Stop)
	fake := &xFakeX{}
	proof := roundTripFunc(func(r *http.Request) (*http.Response, error) { return xResponse(r, 404, ""), nil })
	for i := 1; i <= xSearchMisses; i++ {
		if code := xRun(c, l, clients, fake, proof); code != "x_request_failed" {
			t.Fatal("search 404 reported", code)
		}
		held := clients.NextEligibility("12", "search", time.Now()).After(time.Now().Add(time.Minute))
		if held != (i == xSearchMisses) {
			t.Fatalf("after %d 404s search held = %v", i, held)
		}
	}
	if clients.NextEligibility("12", "post", time.Now()).After(time.Now().Add(time.Minute)) {
		t.Fatal("post reads held")
	}
	out := log.String()
	if strings.Count(out, "takes no searches until") != 1 || !strings.Contains(out, "x account agent1 (@fixture)") || !strings.Contains(out, "HTTP 404") {
		t.Fatalf("log: %q", out)
	}
	for _, secret := range []string{"synthetic-auth", "synthetic-csrf", c.XSession} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret in log: %q", out)
		}
	}
	// A search X answers with data ends the backoff: three more 404s rest
	// search for the first rest's length again.
	clients.mu.Lock()
	clients.identities["12"].refusal.search = time.Time{}
	clients.mu.Unlock()
	served := roundTripFunc(func(r *http.Request) (*http.Response, error) { return xResponse(r, 200, xSearchDataBody), nil })
	if code := xRun(c, l, clients, fake, served); code != "" {
		t.Fatal("served search failed", code)
	}
	clients.mu.Lock()
	r := clients.identities["12"].refusal
	clients.mu.Unlock()
	if r.misses != 0 || r.rests != 0 {
		t.Fatal("served search kept the backoff", r.misses, r.rests)
	}
}

// A locked account's answer rests every read on that identity.
func TestXLockedAnswerRestsEveryRead(t *testing.T) {
	c, l, clients, fake := xWarmFixture(t, "fixture")
	var log strings.Builder
	clients.log = &log
	proof := roundTripFunc(func(r *http.Request) (*http.Response, error) { return xResponse(r, 200, xLockedBody), nil })
	if code := xRun(c, l, clients, fake, proof); code == "" {
		t.Fatal("a locked answer served the read")
	}
	for _, op := range []string{"search", "post", "profile", "thread", ""} {
		if !clients.NextEligibility("12", op, time.Now()).After(time.Now().Add(50 * time.Minute)) {
			t.Fatal("locked account not held for", op)
		}
	}
	if !strings.Contains(log.String(), "X has locked this account (code 326") {
		t.Fatalf("log: %q", log.String())
	}
}

// End to end on a 1-page search: X's LatestTabSrpDenySuspendedUsers gate body
// fails rather than succeeding as an empty page, and rests search for 6h.
func TestXOnePageSuspendedGateFailsAndRestsSearch(t *testing.T) {
	c, l, _ := xFixture(t, coordinator.XRequest{Operation: "search", Query: "bitcoin", Count: 20, Pages: 1})
	c.LocalAccountID = "agent1"
	clients := NewXClients()
	var log strings.Builder
	clients.log = &log
	clients.minGap = 5 * time.Millisecond
	t.Cleanup(clients.Stop)
	fake := &xFakeX{}
	proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return xResponse(r, http.StatusOK, xSuspendedSearchBody), nil
	})
	if code := xRun(c, l, clients, fake, proof); code != "x_request_failed" {
		t.Fatalf("1-page suspended gate reported %q, want x_request_failed", code)
	}
	if !clients.NextEligibility("12", "search", time.Now()).After(time.Now().Add(5 * time.Hour)) {
		t.Fatal("1-page suspended gate did not rest search")
	}
	if clients.NextEligibility("12", "post", time.Now()).After(time.Now().Add(time.Minute)) {
		t.Fatal("search gate rested post reads")
	}
	if !strings.Contains(log.String(), "LatestTabSrpDenySuspendedUsers") {
		t.Fatalf("log: %q", log.String())
	}
}

// End to end on a job: X's HTTP 403 code 64 account-suspended response rests
// every read on that identity for 6h and does not fabricate a response_decode
// span in diagnostics.
func TestXCode64SuspendedRestsEveryReadWithoutResponseDecodeSpan(t *testing.T) {
	c, l, _ := xFixture(t, coordinator.XRequest{Operation: "search", Query: "bitcoin", Count: 20, Pages: 1})
	c.LocalAccountID = "agent1"
	clients := NewXClients()
	var log strings.Builder
	clients.log = &log
	clients.minGap = 5 * time.Millisecond
	t.Cleanup(clients.Stop)
	fake := &xFakeX{}
	store, attempt, ctx := workerDiagnosticAttempt("search", 1)
	proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return xResponse(r, http.StatusForbidden, xAccountSuspendedBody), nil
	})
	if code := (X{Config: c, Base: fake, Proof: proof, Clients: clients}).Run(ctx, l); code != "x_request_failed" {
		t.Fatalf("code 64 reported %q, want x_request_failed", code)
	}
	attempt.Finish("x_request_failed")
	for _, op := range []string{"search", "post", "profile", "thread", ""} {
		if !clients.NextEligibility("12", op, time.Now()).After(time.Now().Add(5 * time.Hour)) {
			t.Fatalf("code 64 account not rested for %q", op)
		}
	}
	if !strings.Contains(log.String(), "suspended (code 64); it takes no X reads until") {
		t.Fatalf("log: %q", log.String())
	}
	record := store.Snapshot().Attempts[0]
	for _, span := range record.Spans {
		if span.Phase == "response_decode" {
			t.Fatalf("HTTP 403 code 64 fabricated a response_decode span: %+v", span)
		}
	}
}
