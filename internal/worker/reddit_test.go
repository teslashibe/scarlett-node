package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/teslashibe/scarlett-node/internal/attempts"
	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/localfs"
)

func redditListing(after any) string {
	return fmt.Sprintf(`{"kind":"Listing","data":{"after":%s,"children":[]}}`, after)
}

func redditPostListing() string {
	return `{"kind":"Listing","data":{"after":null,"children":[{"kind":"t3","data":{"id":"abc","name":"t3_abc","title":"synthetic post","subreddit":"golang","author":"fixture","permalink":"/r/golang/comments/abc/post/"}}]}}`
}

func redditComments(children string) string {
	return `[` + redditPostListing() + `,{"kind":"Listing","data":{"children":[` + children + `]}}]`
}

func redditHTMLPost() string {
	return `<shreddit-post id="t3_abc" post-title="synthetic post" subreddit-name="golang" author="fixture" permalink="/r/golang/comments/abc/post/"></shreddit-post>`
}

func redditFixture(t *testing.T, request coordinator.RedditRequest) (config.Config, coordinator.Lease, redditPlan) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := localfs.EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "session.json")
	session := []byte(`{"token":"synthetic-token","cookies":{"session":"synthetic-cookie"},"proxy":"socks5://user:pass@p.webshare.io:1080"}`)
	if err := localfs.WriteAtomic(path, session, true); err != nil {
		t.Fatal(err)
	}
	plan := redditPlan{Type: "reddit.read", ProofMode: "relay", ProofPolicy: redditRelayPolicy, MaxAttempts: 2, Exchanges: []redditSpec{{Operation: request.Operation, Host: "www.reddit.com", Target: redditInitialTarget(request)}}}
	payload, _ := json.Marshal(plan)
	raw, _ := json.Marshal(request)
	c := config.Config{Profile: "standard", RedditSession: path, MaxInputBytes: 1024, InferenceTimeout: 10 * time.Second}
	l := coordinator.Lease{Version: coordinator.Version, ServiceType: "reddit_read", JobID: "synthetic-reddit", SignedJobID: "synthetic-commitment", Profile: c.Profile, InputSHA256: SHA(string(raw)), Attempt: "1", Fence: "f1", LeaseDeadline: time.Now().Add(time.Minute), SettlementDeadline: time.Now().Add(time.Minute), VerifierToken: strings.Repeat("ab", 32), RedditRequest: &request, RedditPayload: payload}
	return c, l, plan
}

func redditRun(c config.Config, l coordinator.Lease, proof http.RoundTripper) string {
	return (Reddit{Config: c, Proof: proof, MinRequestGap: time.Nanosecond}).Run(context.Background(), l)
}

func redditSuccess(request coordinator.RedditRequest, req *http.Request) *http.Response {
	if req.URL.Query().Get("raw_json") == "1" {
		switch request.Operation {
		case "post_info":
			return xResponse(req, 200, redditPostListing())
		case "post_comments":
			return xResponse(req, 200, redditComments(""))
		default:
			return xResponse(req, 200, redditListing("null"))
		}
	}
	switch request.Operation {
	case "post_info", "post_comments":
		return xResponse(req, 200, redditHTMLPost())
	default:
		return xResponse(req, 200, `<html>public posts</html>`)
	}
}

func TestRedditPublicOperations(t *testing.T) {
	for _, request := range []coordinator.RedditRequest{
		{Operation: "search", Query: "bitcoin", Limit: 25},
		{Operation: "subreddit_search", Subreddit: "golang", Query: "proof", Limit: 25},
		{Operation: "subreddit_listing", Subreddit: "golang", Sort: "hot", Limit: 25},
		{Operation: "post_info", PostID: "abc"},
		{Operation: "post_comments", PostID: "abc", Sort: "old", Limit: 2, Depth: 4},
	} {
		t.Run(request.Operation, func(t *testing.T) {
			c, l, _ := redditFixture(t, request)
			var calls atomic.Int32
			proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls.Add(1)
				if req.URL.Host != "www.reddit.com" || req.Method != http.MethodGet || req.Header.Get("Authorization") != "" || !strings.Contains(req.Header.Get("Cookie"), "synthetic-cookie") {
					t.Error("wrong Reddit request or missing pinned session", req.URL.String(), req.Header)
				}
				return redditSuccess(request, req), nil
			})
			if code := redditRun(c, l, proof); code != "" || calls.Load() != 1 {
				t.Fatal("public Reddit operation failed", code, calls.Load())
			}
		})
	}
}

func TestRedditWireFixture(t *testing.T) {
	raw, err := os.ReadFile("../../api/fixtures/lease-reddit.json")
	if err != nil {
		t.Fatal(err)
	}
	var l coordinator.Lease
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	c, _, _ := redditFixture(t, *l.RedditRequest)
	l.LeaseDeadline, l.SettlementDeadline = time.Now().Add(time.Minute), time.Now().Add(time.Minute)
	plan, deadline, code := validateRedditLease(c, l)
	if code != "" || len(plan.Exchanges) != 1 || plan.MaxAttempts != 2 || !deadline.Equal(l.LeaseDeadline.Add(-xReportMargin)) {
		t.Fatal("wire fixture validation", code, deadline)
	}
	var calls atomic.Int32
	proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return redditSuccess(*l.RedditRequest, req), nil
	})
	if code := redditRun(c, l, proof); code != "" || calls.Load() != 1 {
		t.Fatal("wire fixture execution", code, calls.Load())
	}
}

func TestRedditScarlett347LegacyPlan(t *testing.T) {
	request := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 25}
	c, l, _ := redditFixture(t, request)
	l.RedditPayload = json.RawMessage(`{"type":"reddit.read","proof_mode":"relay","proof_policy":"reddit-relay-v1","exchanges":[{"operation":"Search","query_id":"search","variables":{"query":"bitcoin","limit":25},"features":{"raw_json":true}}],"max_attempts":1}`)
	if got := ProofSampleLimit(c, l); got != 2 {
		t.Fatal("legacy plan did not reserve its derived HTML attempt", got)
	}
	var calls atomic.Int32
	proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return redditSuccess(request, req), nil
	})
	if code := redditRun(c, l, proof); code != "" || calls.Load() != 1 {
		t.Fatal("coordinator #347 legacy plan failed", code, calls.Load())
	}
}

func TestRedditCursorChains(t *testing.T) {
	for _, request := range []coordinator.RedditRequest{
		{Operation: "search", Query: "bitcoin", Limit: 2},
		{Operation: "subreddit_search", Subreddit: "golang", Query: "proof", Limit: 2},
		{Operation: "subreddit_listing", Subreddit: "golang", Sort: "new", Limit: 2},
	} {
		t.Run(request.Operation, func(t *testing.T) {
			c, l, plan := redditFixture(t, request)
			for i := 1; i < 3; i++ {
				source := i - 1
				plan.Exchanges = append(plan.Exchanges, redditSpec{Operation: request.Operation, Host: "www.reddit.com", Target: redditInitialTarget(request), CursorFrom: &source})
			}
			plan.MaxAttempts = 2 * len(plan.Exchanges)
			l.RedditPayload, _ = json.Marshal(plan)
			var calls atomic.Int32
			proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				page := int(calls.Add(1))
				wantAfter := ""
				if page > 1 {
					wantAfter = fmt.Sprintf("t3_next%d", page-1)
				}
				if req.URL.Query().Get("after") != wantAfter {
					t.Error("cursor chain broken", page, req.URL.String(), "want", wantAfter)
				}
				if page == 3 {
					return xResponse(req, 200, redditListing("null")), nil
				}
				return xResponse(req, 200, redditListing(fmt.Sprintf(`"t3_next%d"`, page))), nil
			})
			if code := redditRun(c, l, proof); code != "" || calls.Load() != 3 {
				t.Fatal("cursor pages failed", code, calls.Load())
			}
		})
	}
}

func TestRedditHTMLFallbackAndDoubleRefusal(t *testing.T) {
	for _, request := range []coordinator.RedditRequest{
		{Operation: "search", Query: "bitcoin", Limit: 25},
		{Operation: "subreddit_search", Subreddit: "golang", Query: "proof", Limit: 25},
		{Operation: "subreddit_listing", Subreddit: "golang", Sort: "top", Limit: 25},
		{Operation: "post_info", PostID: "abc"},
		{Operation: "post_comments", PostID: "abc", Sort: "old", Limit: 2, Depth: 4},
	} {
		t.Run(request.Operation, func(t *testing.T) {

			c, l, plan := redditFixture(t, request)
			plan.MaxAttempts = 3
			l.RedditPayload, _ = json.Marshal(plan)
			var calls atomic.Int32
			proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				n := calls.Add(1)
				if n == 1 {
					if req.URL.RequestURI() != plan.Exchanges[0].Target {
						t.Errorf("unexpected initial target %s", req.URL.RequestURI())
					}
					return xResponse(req, 403, "forbidden"), nil
				}
				if (request.Operation == "post_info" || request.Operation == "post_comments") && n == 2 {
					resp := xResponse(req, 301, "")
					q := ""
					if req.URL.RawQuery != "" {
						q = "?" + req.URL.RawQuery
					}
					resp.Header.Set("Location", "https://www.reddit.com/r/golang/comments/abc/synthetic_post/"+q)
					return resp, nil
				}
				return redditSuccess(request, req), nil
			})
			wantCalls := int32(2)
			if request.Operation == "post_info" || request.Operation == "post_comments" {
				wantCalls = 3
			}
			if code := redditRun(c, l, proof); code != "" || calls.Load() != wantCalls {
				t.Fatal("HTML fallback failed", code, calls.Load(), "want", wantCalls)
			}

			calls.Store(0)
			proof = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if calls.Add(1) > 2 {
					t.Error("unexpected request after HTML refusal")
				}
				return xResponse(req, 403, "forbidden"), nil
			})
			if code := redditRun(c, l, proof); code != "reddit_request_failed" || calls.Load() != 2 {
				t.Fatal("double provider refusal must stop this read", code, calls.Load())
			}
		})
	}
}

func TestReddit502RetryAndCursorTermination(t *testing.T) {

	c, l, plan := redditFixture(t, coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 2})
	plan.MaxAttempts = 3
	l.RedditPayload, _ = json.Marshal(plan)
	var calls atomic.Int32
	proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return xResponse(req, 502, `Bad Gateway`), nil
		}
		return redditSuccess(*l.RedditRequest, req), nil
	})
	if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 {
		t.Fatal("502 auto-retry failed", code, calls.Load())
	}

	calls.Store(0)
	proof = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return xResponse(req, 502, `Bad Gateway`), nil
	})
	if code := redditRun(c, l, proof); code != "reddit_request_failed" || calls.Load() != 3 {
		t.Fatal("persistent 502 misclassified", code, calls.Load())
	}

	c, l, plan = redditFixture(t, coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 2})
	source := 0
	plan.Exchanges = append(plan.Exchanges, redditSpec{Operation: "search", Host: "www.reddit.com", Target: redditInitialTarget(*l.RedditRequest), CursorFrom: &source})
	plan.MaxAttempts = 4
	l.RedditPayload, _ = json.Marshal(plan)
	calls.Store(0)
	proof = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return xResponse(req, 200, redditListing("null")), nil
	})
	if code := redditRun(c, l, proof); code != "reddit_incomplete" || calls.Load() != 1 {
		t.Fatal("missing cursor did not stop the chain", code, calls.Load())
	}
}

func TestRedditCommentJSONExpansionSeparatelyPinned(t *testing.T) {
	request := coordinator.RedditRequest{Operation: "post_comments", PostID: "abc", Sort: "old", Limit: 2, Depth: 4}
	c, l, plan := redditFixture(t, request)
	expansion := "/api/morechildren.json?" + "api_type=json&children=comment1&depth=4&limit_children=false&link_id=t3_abc&raw_json=1&sort=old"
	plan.Exchanges = append(plan.Exchanges, redditSpec{Operation: request.Operation, Host: "www.reddit.com", Target: expansion})
	plan.MaxAttempts = 4
	l.RedditPayload, _ = json.Marshal(plan)
	var calls atomic.Int32
	proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch calls.Add(1) {
		case 1:
			return xResponse(req, 200, redditComments(`{"kind":"more","data":{"id":"more1","children":["comment1"]}}`)), nil
		case 2:
			if req.URL.RequestURI() != expansion {
				t.Error("wrong expansion target", req.URL.String())
			}
			return xResponse(req, 200, `{"json":{"errors":[],"data":{"things":[]}}}`), nil
		default:
			t.Error("extra expansion")
			return nil, errors.New("extra")
		}
	})
	if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 {
		t.Fatal("pinned JSON expansion failed", code, calls.Load())
	}
}

func TestRedditUnpinnedExpansionStopsAtInitialPage(t *testing.T) {
	request := coordinator.RedditRequest{Operation: "post_comments", PostID: "abc", Sort: "old", Limit: 2, Depth: 4}
	c, l, _ := redditFixture(t, request)
	var calls atomic.Int32
	proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return xResponse(req, 200, redditComments(`{"kind":"more","data":{"id":"more1","children":["comment1"]}}`)), nil
	})
	if code := redditRun(c, l, proof); code != "" || calls.Load() != 1 {
		t.Fatal("initial comments must succeed without requesting more", code, calls.Load())
	}
}

func TestRedditRejectedPlansNeverReachTransport(t *testing.T) {
	request := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 25}
	c, original, plan := redditFixture(t, request)
	cases := map[string]func(*coordinator.Lease){
		"hash":    func(l *coordinator.Lease) { l.InputSHA256 = SHA("other") },
		"service": func(l *coordinator.Lease) { l.ServiceType = "x_read" },
		"one attempt": func(l *coordinator.Lease) {
			p := plan
			p.MaxAttempts = 1
			l.RedditPayload, _ = json.Marshal(p)
		},
		"wrong target": func(l *coordinator.Lease) {
			p := plan
			p.Exchanges[0].Target = "/search.json?limit=25&q=other&raw_json=1"
			l.RedditPayload, _ = json.Marshal(p)
		},
		"wrong host": func(l *coordinator.Lease) {
			p := plan
			p.Exchanges[0].Host = "oauth.reddit.com"
			l.RedditPayload, _ = json.Marshal(p)
		},
		"legacy variables changed": func(l *coordinator.Lease) {
			l.RedditPayload = json.RawMessage(`{"type":"reddit.read","proof_mode":"relay","proof_policy":"reddit-relay-v1","exchanges":[{"operation":"Search","query_id":"search","variables":{"query":"other","limit":25},"features":{"raw_json":true}}],"max_attempts":1}`)
		},
		"missing proof mode": func(l *coordinator.Lease) {
			p := plan
			p.ProofMode = ""
			l.RedditPayload, _ = json.Marshal(p)
		},
		"retired mpc proof mode": func(l *coordinator.Lease) {
			p := plan
			p.ProofMode = "mpc"
			l.RedditPayload, _ = json.Marshal(p)
		},
		"wrong proof policy": func(l *coordinator.Lease) {
			p := plan
			p.ProofPolicy = "x-relay-v1"
			l.RedditPayload, _ = json.Marshal(p)
		},
		"X mixed in": func(l *coordinator.Lease) { l.XPayload = json.RawMessage(`{}`) },
		"expired":    func(l *coordinator.Lease) { l.LeaseDeadline = time.Now().Add(-time.Second) },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			l := original
			edit(&l)
			var calls atomic.Int32
			proof := roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls.Add(1)
				return nil, errors.New("must not call")
			})
			if code := redditRun(c, l, proof); code == "" || calls.Load() != 0 {
				t.Fatal("invalid work reached provider", code, calls.Load())
			}
		})
	}
}

func TestRedditProviderFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		status   int
		code     string
		cooldown bool
	}{{401, "auth_required", false}, {400, "reddit_request_failed", false}, {429, "reddit_rate_limited", true}} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			request := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 25}
			c, l, _ := redditFixture(t, request)
			var waited time.Duration
			c.AccountCooldown = func(wait time.Duration) { waited = wait }
			var calls atomic.Int32
			proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls.Add(1)
				return xResponse(req, tc.status, `provider failure`), nil
			})
			if code := redditRun(c, l, proof); code != tc.code || calls.Load() != 1 || (waited > 0) != tc.cooldown {
				t.Fatal("provider failure classification", code, calls.Load(), waited)
			}
		})
	}
}

func TestRedditRelayAndStickyProxy(t *testing.T) {
	ResetRelayHaltForTests()
	t.Cleanup(ResetRelayHaltForTests)
	request := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 25}
	c, l, _ := redditFixture(t, request)
	session, _, err := readRedditSession(c.RedditSession)
	if err != nil {
		t.Fatal(err)
	}
	transport, _, err := (Reddit{Config: c}).transport(session, l.VerifierToken)
	if err != nil {
		t.Fatal(err)
	}
	proof := transport.(RedditTransport)
	if proof.Proxy == nil || proof.Proxy.Scheme != "socks5" || proof.Proxy.Host != "p.webshare.io" || proof.Proxy.Port != 1080 || proof.Proxy.Authorization == "" {
		t.Fatal("sticky Reddit relay transport lost its proxy", proof)
	}
	var calls atomic.Int32
	fake := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return redditSuccess(request, req), nil
	})
	if code := redditRun(c, l, fake); code != "" || calls.Load() != 1 {
		t.Fatal("Reddit relay failed", code, calls.Load())
	}
	HaltRelay("synthetic misuse")
	if code := redditRun(c, l, fake); code != "invalid_lease" || calls.Load() != 1 {
		t.Fatal("relay ran while halted", code, calls.Load())
	}
}

func TestRedditProofTrafficBound(t *testing.T) {
	if attempts.MaxProofSamples < maxRedditAttempts {
		t.Fatal("journal does not hold JSON plus HTML for every Reddit exchange")
	}
	request := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 25}
	c, l, plan := redditFixture(t, request)
	for i := 1; i < maxRedditExchanges; i++ {
		source := i - 1
		plan.Exchanges = append(plan.Exchanges, redditSpec{Operation: request.Operation, Host: "www.reddit.com", Target: redditInitialTarget(request), CursorFrom: &source})
	}
	plan.MaxAttempts = maxRedditAttempts
	l.RedditPayload, _ = json.Marshal(plan)
	if got := ProofSampleLimit(c, l); got != maxRedditAttempts {
		t.Fatal("Reddit durable attempt bound", got)
	}
	j, err := attempts.Open(filepath.Join(t.TempDir(), "attempts"))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	r := attempts.Record{JobID: l.JobID, Attempt: l.Attempt, Fence: l.Fence, Fingerprint: attempts.Hash([]byte("synthetic Reddit lease")), Deadline: l.LeaseDeadline}
	if err := j.Begin(r); err != nil {
		t.Fatal(err)
	}
	ctx := WithProofObserver(context.Background(), func() (func(attempts.ProofSample) error, error) {
		ordinal, err := j.BeginProof(r, maxRedditAttempts)
		if err != nil {
			return nil, err
		}
		return func(sample attempts.ProofSample) error { sample.Ordinal = ordinal; return j.CompleteProof(r, sample) }, nil
	})
	t.Setenv("SCARLETT_FAKE_PROVER", "reddit")
	transport := RedditTransport{Prover: os.Args[0], Verifier: "verifier:7047", Token: strings.Repeat("ab", 32)}
	for i := 0; i < maxRedditAttempts; i++ {
		req := mustRequest(t, http.MethodGet, fmt.Sprintf("https://www.reddit.com/search.json?q=rust%d&raw_json=1", i)).WithContext(ctx)
		resp, err := transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	if err := j.FinishProofTraffic(r); err != nil {
		t.Fatal(err)
	}
	pending, err := j.Pending()
	if err != nil || len(pending) != 1 || pending[0].ProofTraffic == nil || len(pending[0].ProofTraffic.Samples) != maxRedditAttempts {
		t.Fatal("missing Reddit proof samples", err, pending)
	}
	for i, sample := range pending[0].ProofTraffic.Samples {
		if sample.Ordinal != i+1 {
			t.Fatal("Reddit proof ordinal", sample)
		}
	}
}

func TestRedditObservedRead(t *testing.T) {
	request := coordinator.RedditRequest{Operation: "search", Query: "fixture", Limit: 2}
	for _, status := range []int{200, 403, 404, 429, 0} {
		c, l, _ := redditFixture(t, request)
		count := 0
		c.ObserveRedditRead = func(op string, httpStatus int, served bool) {
			count++
			if op != "search" || httpStatus != status || served != (status == 200) {
				t.Errorf("wrong read %q %d %t", op, httpStatus, served)
			}
		}
		redditRun(c, l, roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if status == 0 {
				return nil, errors.New("unavailable")
			}
			return xResponse(req, status, redditListing("null")), nil
		}))
		if count != 1 {
			t.Errorf("status %d observed %d times", status, count)
		}
	}
}

func TestRedditRequestCatalogMatchesPinnedReads(t *testing.T) {
	raw, err := os.ReadFile("../../api/fixtures/reddit-request-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Operations map[string]redditSpec `json:"operations"`
	}
	if err := json.Unmarshal(raw, &catalog); err != nil || len(catalog.Operations) != 5 {
		t.Fatal("invalid Reddit catalog", err)
	}
	for _, request := range []coordinator.RedditRequest{
		{Operation: "search", Query: "bitcoin", Limit: 25},
		{Operation: "subreddit_search", Subreddit: "golang", Query: "bitcoin", Limit: 25},
		{Operation: "subreddit_listing", Subreddit: "golang", Sort: "hot", Limit: 25},
		{Operation: "post_info", PostID: "abc123"},
		{Operation: "post_comments", PostID: "abc123", Sort: "confidence", Limit: 200},
	} {
		s := catalog.Operations[request.Operation]
		if s.Operation != request.Operation || s.Host != "www.reddit.com" || s.Target != redditInitialTarget(request) || s.CursorFrom != nil {
			t.Errorf("catalog drift for %s", request.Operation)
		}
	}
}

func TestRedditCommentHealthMatchesFocalPost(t *testing.T) {
	request := coordinator.RedditRequest{Operation: "post_comments", PostID: "abc", Sort: "confidence", Limit: 20, Depth: 4}
	body := redditComments(`{"kind":"t1","data":{"id":"top","link_id":"t3_abc","replies":{"kind":"Listing","data":{"children":[{"kind":"t1","data":{"id":"reply","link_id":"t3_abc","parent_id":"t1_top"}}]}}}}`)
	for _, tc := range []struct {
		name, body, code string
		status, calls    int
	}{
		{"replies", body, "", 200, 1},
		{"empty", redditComments(""), "", 200, 1},
		{"wrong post", strings.Replace(body, `"id":"abc"`, `"id":"other"`, 1), "reddit_incomplete", 200, 1},
		{"unrelated reply", strings.Replace(body, `"id":"reply","link_id":"t3_abc"`, `"id":"reply","link_id":"t3_other"`, 1), "reddit_incomplete", 200, 1},
		{"denied", "Forbidden", "reddit_request_failed", 403, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, l, _ := redditFixture(t, request)
			calls, observations := 0, 0
			var wait time.Duration
			c.AccountCooldown = func(d time.Duration) { wait = d }
			c.ObserveRedditRead = func(op string, status int, served bool) {
				observations++
				if op != "post_comments" || status != tc.status || served != (tc.code == "") {
					t.Errorf("unexpected comment health %s %d %v", op, status, served)
				}
			}
			code := redditRun(c, l, roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				res := xResponse(req, tc.status, tc.body)
				if tc.status == 403 {
					res.Header.Set("Retry-After", "1800")
				}
				return res, nil
			}))
			if calls != tc.calls || observations != 1 || code != tc.code {
				t.Fatalf("calls %d observations %d code %q", calls, observations, code)
			}
			if tc.status == 403 && wait != 30*time.Minute || tc.status != 403 && wait != 0 {
				t.Errorf("unexpected hold %v", wait)
			}
		})
	}
}

func TestRedditRetryAfter(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	for value, want := range map[string]time.Duration{"": 0, "-1": 0, "n/a": 0, "30": 30 * time.Second, now.Add(time.Hour).Format(http.TimeFormat): time.Hour, now.Add(-time.Minute).Format(http.TimeFormat): 0} {
		if got := redditRetryAfter(value, now); got != want {
			t.Errorf("got %v want %v", got, want)
		}
	}
}

func TestRedditHTMLFallbackAndProxy502Classification(t *testing.T) {
	t.Run("post_info_json_403_falls_back_to_canonical_html", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "post_info", PostID: "abc"}
		c, l, plan := redditFixture(t, request)
		plan.MaxAttempts = 3
		l.RedditPayload, _ = json.Marshal(plan)
		var paths []string
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			paths = append(paths, req.URL.RequestURI())
			switch req.URL.Path {
			case "/api/info":
				return xResponse(req, 403, "Blocked"), nil
			case "/comments/abc/":
				res := xResponse(req, 301, "")
				res.Header.Set("Location", "https://www.reddit.com/r/golang/comments/abc/post/")
				return res, nil
			case "/r/golang/comments/abc/post/":
				return xResponse(req, 200, redditHTMLPost()), nil
			default:
				t.Fatalf("unexpected path %s", req.URL.Path)
				return nil, nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || len(paths) != 3 {
			t.Fatalf("code=%q paths=%v", code, paths)
		}
	})

	t.Run("proxy_502_exhausted_reports_reddit_request_failed_without_spending_verifier_budget", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 25}
		c, l, _ := redditFixture(t, request)
		var calls atomic.Int32
		proof := roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return nil, errors.New("reddit prover failed: egress proxy returned HTTP/1.1 502 Bad Gateway")
		})
		if code := redditRun(c, l, proof); code != "reddit_request_failed" || calls.Load() != 3 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("deduplicate_reddit_cookies_collapses_rotated_cookiejar_duplicates", func(t *testing.T) {
		h := http.Header{}
		h.Add("Cookie", "token_v2=tok; reddit_session=sess; session_tracker=old_tracker; edgebucket=pub")
		h.Add("Cookie", "session_tracker=new_tracker; loid=new_loid")
		deduplicateRedditCookies(h)
		if got := h.Values("Cookie"); len(got) != 1 || got[0] != "token_v2=tok; reddit_session=sess; session_tracker=new_tracker; edgebucket=pub; loid=new_loid" {
			t.Fatalf("deduplicated Cookie = %q", got)
		}
	})
}
