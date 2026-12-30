package coordinator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFundedAcceptanceExactTermsAndAuthority(t *testing.T) {
	offer := Lease{Version: Version, ServiceType: "x_read", JobID: "synthetic-funded", SignedJobID: strings.Repeat("a", 64), RequestSHA256: strings.Repeat("b", 64), Attempt: "attempt", Fence: "fence", Profile: "p", AcceptanceRequired: true, LeaseDeadline: time.Now().Add(time.Minute), SettlementDeadline: time.Now().Add(time.Minute), XPayload: json.RawMessage(`{"type":"x.read","proof_mode":"relay","proof_policy":"x-relay-v1"}`)}
	offer.SettlementDeadline = offer.LeaseDeadline
	for _, name := range []string{"valid", "prototype", "state", "fence", "request", "terms", "payload", "deadline", "token", "missing-required", "refused"} {
		t.Run(name, func(t *testing.T) {
			accepted := offer
			accepted.VerifierToken = strings.Repeat("c", 64)
			reply := LeaseAcceptance{Version: Version, State: "leased", FundingAuthority: "production_receipt", Lease: accepted}
			switch name {
			case "prototype":
				reply.FundingAuthority = "prototype"
			case "state":
				reply.State = "pending"
			case "fence":
				reply.Lease.Fence = "other"
			case "request":
				reply.Lease.RequestSHA256 = strings.Repeat("d", 64)
			case "terms":
				reply.Lease.SignedJobID = strings.Repeat("d", 64)
			case "payload":
				reply.Lease.XPayload = json.RawMessage(`{"type":"other"}`)
			case "deadline":
				reply.Lease.LeaseDeadline = time.Now().Add(-time.Second)
			case "token":
				reply.Lease.VerifierToken = strings.Repeat("C", 64)
			case "missing-required":
				reply.Lease.AcceptanceRequired = false
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/node/v1/jobs/synthetic-funded/accept" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer synthetic-credential" {
					t.Error("unscoped acceptance")
				}
				var in map[string]string
				if json.NewDecoder(r.Body).Decode(&in) != nil || len(in) != 5 || in["version"] != Version || in["attempt"] != offer.Attempt || in["fence"] != offer.Fence || in["request_sha256"] != offer.RequestSHA256 || in["terms_sha256"] != offer.SignedJobID {
					t.Error("request did not bind exact quote/request")
				}
				if name == "refused" {
					w.WriteHeader(409)
					return
				}
				json.NewEncoder(w).Encode(reply)
			}))
			defer server.Close()
			client := New(server.URL, "synthetic-credential")
			client.HTTP = server.Client()
			got, err := client.Accept(context.Background(), offer)
			if name == "valid" {
				if err != nil || got.VerifierToken != accepted.VerifierToken {
					t.Fatal("valid synthetic acceptance denied", err)
				}
			} else if err == nil {
				t.Fatal("untrusted acceptance authorized work")
			}
		})
	}
	for _, origin := range []string{"http://127.0.0.1:1", "https://example.invalid/path", "https://example.invalid?q=1"} {
		client := New(origin, "synthetic")
		if _, err := client.Accept(context.Background(), offer); err == nil {
			t.Fatal("untrusted coordinator origin allowed")
		}
	}
}

func TestAcceptanceFitsMaximalBoundedXPayloadAndRejectsOversize(t *testing.T) {
	var offer Lease
	raw, err := os.ReadFile("../../api/fixtures/lease-offer.json")
	if err != nil || json.Unmarshal(raw, &offer) != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	offer.LeaseDeadline = time.Now().Add(time.Minute)
	offer.SettlementDeadline = offer.LeaseDeadline
	if json.Unmarshal(offer.XPayload, &payload) != nil {
		t.Fatal("invalid fixture")
	}
	payload["padding"] = strings.Repeat("x", 60_000)
	encoded, _ := json.Marshal(payload)
	offer.XPayload = encoded
	accepted := offer
	accepted.VerifierToken = strings.Repeat("c", 64)
	reply, _ := json.Marshal(LeaseAcceptance{Version: Version, State: "leased", FundingAuthority: "production_receipt", Lease: accepted})
	if len(reply) > maxReplyBytes {
		t.Fatal("fixture exceeds reply bound", len(reply))
	}
	for _, oversized := range []bool{false, true} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if oversized {
				io.WriteString(w, strings.Repeat("x", maxReplyBytes+1))
				return
			}
			w.Write(reply)
		}))
		client := New(server.URL, "synthetic")
		client.HTTP = server.Client()
		_, err = client.Accept(context.Background(), offer)
		server.Close()
		if (err != nil) != oversized {
			t.Fatal("wrong bounded acceptance response", err)
		}
	}
}

func TestUnboundedOrPrefilledCommunityOfferDoesNotCallCoordinator(t *testing.T) {
	offer := Lease{Version: Version, ServiceType: "x_read", JobID: "synthetic", Attempt: "attempt", Fence: "fence", AcceptanceRequired: true, SignedJobID: strings.Repeat("a", 64), RequestSHA256: strings.Repeat("b", 64), LeaseDeadline: time.Now().Add(time.Minute)}
	offer.SettlementDeadline = offer.LeaseDeadline
	var calls int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(503) }))
	defer server.Close()
	client := New(server.URL, "synthetic")
	client.HTTP = server.Client()
	for _, edit := range []func(*Lease){func(l *Lease) { l.AcceptanceRequired = false }, func(l *Lease) { l.VerifierToken = strings.Repeat("c", 64) }, func(l *Lease) { l.RequestSHA256 = "invalid" }, func(l *Lease) {
		l.LeaseDeadline = time.Now().Add(MaxXOfferLifetime + OfferClockSkew + time.Second)
		l.SettlementDeadline = l.LeaseDeadline
	}, func(l *Lease) { l.SettlementDeadline = l.LeaseDeadline.Add(time.Second) }, func(l *Lease) { l.ServiceType = "unknown" }} {
		changed := offer
		edit(&changed)
		if _, err := client.Accept(context.Background(), changed); err == nil {
			t.Fatal("unsafe offer accepted")
		}
	}
	if calls != 0 {
		t.Fatal("unsafe offer contacted coordinator")
	}
}

func TestFundedAcceptanceBindsMicroUSDQuoteCommitment(t *testing.T) {
	termsDigest := func(asset string, atoms int64) string {
		identity := fmt.Sprintf(`{"terms":{"nodeId":"synthetic-node","service":"x_read","policyReference":"x-relay-v1","operation":"search","exchanges":1,"quote":{"asset":%q,"amountAtoms":%d,"pricingReference":"synthetic-price-v1"}},"requestHash":%q}`, asset, atoms, strings.Repeat("b", 64))
		sum := sha256.Sum256([]byte(identity))
		return hex.EncodeToString(sum[:])
	}
	for _, denomination := range []string{"usd", "usdc", "usd_micros"} {
		t.Run(denomination, func(t *testing.T) {
			offer := Lease{Version: Version, ServiceType: "x_read", JobID: "synthetic-quote", SignedJobID: termsDigest(denomination, 100), RequestSHA256: strings.Repeat("b", 64), Attempt: "attempt", Fence: "fence", Profile: "p", AcceptanceRequired: true, LeaseDeadline: time.Now().Add(time.Minute)}
			offer.SettlementDeadline = offer.LeaseDeadline
			otherDenomination := "usd_micros"
			if denomination == otherDenomination {
				otherDenomination = "usd"
			}
			for _, responseDigest := range []string{offer.SignedJobID, termsDigest(otherDenomination, 100), termsDigest(denomination, 101)} {
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var request map[string]string
					if json.NewDecoder(r.Body).Decode(&request) != nil || request["terms_sha256"] != offer.SignedJobID {
						t.Error("funded acceptance changed the offered quote commitment")
					}
					accepted := offer
					accepted.SignedJobID = responseDigest
					accepted.VerifierToken = strings.Repeat("c", 64)
					json.NewEncoder(w).Encode(LeaseAcceptance{Version: Version, State: "leased", FundingAuthority: "production_receipt", Lease: accepted})
				}))
				client := New(server.URL, "synthetic-credential")
				client.HTTP = server.Client()
				got, err := client.Accept(context.Background(), offer)
				server.Close()
				if responseDigest == offer.SignedJobID {
					if err != nil || got.SignedJobID != offer.SignedJobID {
						t.Fatal("exact denomination commitment rejected", err)
					}
				} else if err == nil {
					t.Fatal("changed quote denomination or amount authorized execution")
				}
			}
		})
	}
}

type acceptReply struct {
	status     int
	retryAfter string
	code       string
}

func acceptRetryServer(t *testing.T, offer Lease, replies []acceptReply) (*Client, *atomic.Int32, func() []time.Time) {
	t.Helper()
	var calls atomic.Int32
	var mu sync.Mutex
	arrivals := []time.Time{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		if r.URL.Path != "/api/node/v1/jobs/"+offer.JobID+"/accept" || json.NewDecoder(r.Body).Decode(&in) != nil || in["attempt"] != offer.Attempt || in["fence"] != offer.Fence || in["terms_sha256"] != offer.SignedJobID {
			t.Error("retry changed the acceptance request")
		}
		n := int(calls.Add(1)) - 1
		mu.Lock()
		arrivals = append(arrivals, time.Now())
		mu.Unlock()
		if n < len(replies) {
			if replies[n].retryAfter != "" {
				w.Header().Set("Retry-After", replies[n].retryAfter)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(replies[n].status)
			if replies[n].code != "" {
				json.NewEncoder(w).Encode(ErrorReply{Error: ErrorDetail{Code: replies[n].code, Message: "synthetic"}})
			}
			return
		}
		accepted := offer
		accepted.VerifierToken = strings.Repeat("c", 64)
		json.NewEncoder(w).Encode(LeaseAcceptance{Version: Version, State: "leased", FundingAuthority: "production_receipt", Lease: accepted})
	}))
	t.Cleanup(server.Close)
	client := New(server.URL, "synthetic-credential")
	client.HTTP = server.Client()
	return client, &calls, func() []time.Time {
		mu.Lock()
		defer mu.Unlock()
		return append([]time.Time(nil), arrivals...)
	}
}

func retryOffer(deadline time.Duration) Lease {
	offer := Lease{Version: Version, ServiceType: "x_read", JobID: "synthetic-retry", SignedJobID: strings.Repeat("a", 64), RequestSHA256: strings.Repeat("b", 64), Attempt: "attempt", Fence: "fence", Profile: "p", AcceptanceRequired: true, LeaseDeadline: time.Now().Add(deadline)}
	offer.SettlementDeadline = offer.LeaseDeadline
	return offer
}

func TestAcceptRetriesBusyAndUnavailableHonouringRetryAfter(t *testing.T) {
	offer := retryOffer(time.Minute)
	client, calls, _ := acceptRetryServer(t, offer, []acceptReply{{503, "2", "dispatch_busy"}, {503, "", "network_unavailable"}, {503, "600", "dispatch_busy"}})
	var waits []time.Duration
	client.retryWait = func(after time.Duration) time.Duration {
		waits = append(waits, after)
		return time.Millisecond
	}
	got, err := client.Accept(context.Background(), offer)
	if err != nil || got.VerifierToken != strings.Repeat("c", 64) {
		t.Fatal("retried acceptance failed", err)
	}
	if calls.Load() != 4 || !reflect.DeepEqual(waits, []time.Duration{2 * time.Second, time.Second, MaxRetryAfter}) {
		t.Fatalf("calls %d, Retry-After waits %v", calls.Load(), waits)
	}
}

func TestAcceptRetryLimit(t *testing.T) {
	offer := retryOffer(time.Minute)
	busy := acceptReply{503, "1", "dispatch_busy"}
	client, calls, _ := acceptRetryServer(t, offer, []acceptReply{busy, busy, busy, busy, busy})
	retries := 0
	client.retryWait = func(time.Duration) time.Duration { retries++; return time.Millisecond }
	_, err := client.Accept(context.Background(), offer)
	var status *StatusError
	if !errors.As(err, &status) || status.Status != 503 || status.Code != "dispatch_busy" {
		t.Fatal("exhausted retries reported as", err)
	}
	if calls.Load() != 1+acceptRetries || retries != acceptRetries {
		t.Fatalf("calls %d, retries %d", calls.Load(), retries)
	}
}

func TestAcceptWithoutRetrySendsOnce(t *testing.T) {
	offer := retryOffer(time.Minute)
	busy := acceptReply{503, "1", "dispatch_busy"}
	client, calls, _ := acceptRetryServer(t, offer, []acceptReply{busy, busy})
	client.retryWait = func(time.Duration) time.Duration { t.Error("rejection acceptance retried"); return time.Millisecond }
	_, err := client.Accept(WithoutAcceptRetry(context.Background()), offer)
	var status *StatusError
	if !errors.As(err, &status) || status.Code != "dispatch_busy" || calls.Load() != 1 {
		t.Fatalf("calls %d, error %v", calls.Load(), err)
	}

	client, calls, _ = acceptRetryServer(t, offer, nil)
	if got, err := client.Accept(WithoutAcceptRetry(context.Background()), offer); err != nil || got.VerifierToken != strings.Repeat("c", 64) || calls.Load() != 1 {
		t.Fatalf("calls %d, error %v", calls.Load(), err)
	}
}

func TestAcceptRetriesAShortRateLimit(t *testing.T) {
	offer := retryOffer(time.Minute)
	client, calls, _ := acceptRetryServer(t, offer, []acceptReply{{429, "1", "rate_limited"}, {429, "2", "rate_limited"}})
	var waits []time.Duration
	client.retryWait = func(after time.Duration) time.Duration {
		waits = append(waits, after)
		return time.Millisecond
	}
	got, err := client.Accept(context.Background(), offer)
	if err != nil || got.VerifierToken != strings.Repeat("c", 64) {
		t.Fatal("rate-limited acceptance failed", err)
	}
	if calls.Load() != 3 || !reflect.DeepEqual(waits, []time.Duration{time.Second, 2 * time.Second}) {
		t.Fatalf("calls %d, Retry-After waits %v", calls.Load(), waits)
	}
}

func TestAcceptNeverRetriesRefusals(t *testing.T) {
	for _, reply := range []acceptReply{{401, "1", "node_unauthorized"}, {404, "1", "attempt_unavailable"}, {409, "1", "attempt_conflict"}, {429, "3", "rate_limited"}, {429, "", "rate_limited"}, {429, "1", ""}, {400, "", "invalid_request"}, {503, "1", "dispatch_unavailable"}, {503, "1", ""}, {500, "1", "network_unavailable"}} {
		offer := retryOffer(time.Minute)
		client, calls, _ := acceptRetryServer(t, offer, []acceptReply{reply, reply})
		client.retryWait = func(time.Duration) time.Duration { t.Error("refusal retried", reply); return time.Millisecond }
		if _, err := client.Accept(context.Background(), offer); err == nil {
			t.Fatal("refused acceptance authorized work", reply)
		}
		if calls.Load() != 1 {
			t.Fatalf("%+v: %d requests", reply, calls.Load())
		}
	}
}

func TestAcceptRefusedOnlyWhenNoLeaseCanExist(t *testing.T) {
	for _, tc := range []struct {
		replies []acceptReply
		refused bool
	}{
		{[]acceptReply{{400, "", "invalid_request"}}, true},
		{[]acceptReply{{401, "", "node_unauthorized"}}, true},
		{[]acceptReply{{404, "", "attempt_unavailable"}}, true},
		{[]acceptReply{{409, "", "attempt_conflict"}}, true},
		{[]acceptReply{{429, "", "rate_limited"}}, true},
		{[]acceptReply{{429, "1", "rate_limited"}, {429, "1", "rate_limited"}, {429, "1", "rate_limited"}, {429, "1", "rate_limited"}}, true},
		{[]acceptReply{{503, "1", "dispatch_busy"}, {429, "", "rate_limited"}}, true},
		{[]acceptReply{{503, "1", "dispatch_busy"}, {409, "", "attempt_conflict"}}, true},
		{[]acceptReply{{503, "1", "network_unavailable"}, {429, "", "rate_limited"}}, false},
		{[]acceptReply{{503, "1", "network_unavailable"}, {409, "", "attempt_conflict"}}, false},
		{[]acceptReply{{503, "1", "network_unavailable"}, {503, "1", "network_unavailable"}, {503, "1", "network_unavailable"}, {503, "1", "network_unavailable"}}, false},
		{[]acceptReply{{503, "", "dispatch_unavailable"}}, false},
		{[]acceptReply{{500, "", ""}}, false},
		{[]acceptReply{{502, "", ""}}, false},
		{[]acceptReply{{200, "", ""}}, false},
	} {
		offer := retryOffer(time.Minute)
		client, _, _ := acceptRetryServer(t, offer, tc.replies)
		client.retryWait = func(time.Duration) time.Duration { return time.Millisecond }
		_, err := client.Accept(context.Background(), offer)
		if err == nil || AcceptRefused(err) != tc.refused {
			t.Fatalf("%+v: refused %v, error %v", tc.replies, AcceptRefused(err), err)
		}
	}

	offer := retryOffer(time.Minute)
	client, _, _ := acceptRetryServer(t, offer, nil)
	client.Origin = "https://127.0.0.1:1"
	if _, err := client.Accept(context.Background(), offer); err == nil || AcceptRefused(err) || !errors.Is(err, ErrUnavailable) {
		t.Fatal("transport failure read as a refusal", err)
	}
}

func TestAcceptRetryStopsBeforeLeaseDeadline(t *testing.T) {
	busy := acceptReply{503, "15", "dispatch_busy"}
	offer := retryOffer(40 * time.Second)
	client, calls, _ := acceptRetryServer(t, offer, []acceptReply{busy, busy})
	started := time.Now()
	if _, err := client.Accept(context.Background(), offer); err == nil {
		t.Fatal("busy acceptance authorized work")
	}

	if calls.Load() != 1 || time.Since(started) > 5*time.Second {
		t.Fatalf("retried into the last 30 seconds: %d requests in %v", calls.Load(), time.Since(started))
	}

	unavailable := acceptReply{503, "", "network_unavailable"}
	offer = retryOffer(acceptRetryMargin + 2500*time.Millisecond)
	client, calls, _ = acceptRetryServer(t, offer, []acceptReply{unavailable, unavailable, unavailable, unavailable})
	client.retryWait = func(after time.Duration) time.Duration { return after }
	if _, err := client.Accept(context.Background(), offer); err == nil {
		t.Fatal("unavailable acceptance authorized work")
	}
	if calls.Load() != 3 {
		t.Fatalf("%d requests before the deadline margin, want 3", calls.Load())
	}
}

func TestAcceptRetryWaitsRetryAfterAndStopsOnCancel(t *testing.T) {
	offer := retryOffer(time.Minute)
	client, calls, arrivals := acceptRetryServer(t, offer, []acceptReply{{503, "1", "dispatch_busy"}})
	if _, err := client.Accept(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	at := arrivals()
	if gap := at[1].Sub(at[0]); calls.Load() != 2 || gap < time.Second || gap > 2500*time.Millisecond {
		t.Fatalf("retry after %v, %d requests", gap, calls.Load())
	}
	client, calls, _ = acceptRetryServer(t, offer, []acceptReply{{503, "1", "dispatch_busy"}})
	ctx, cancel := context.WithCancel(context.Background())

	var waiting time.Time
	client.retryWait = func(time.Duration) time.Duration {
		waiting = time.Now()
		time.AfterFunc(50*time.Millisecond, cancel)
		return 10 * time.Second
	}
	if _, err := client.Accept(ctx, offer); err == nil {
		t.Fatal("cancelled acceptance authorized work")
	}
	if calls.Load() != 1 || waiting.IsZero() || time.Since(waiting) > time.Second {
		t.Fatalf("cancel did not end the retry wait: %d requests, waited %v", calls.Load(), time.Since(waiting))
	}
}

func TestValidOfferToleratesSlowLocalClock(t *testing.T) {
	now := time.Now()
	for _, service := range []string{"x_read", "reddit_read", "web"} {
		offer := Lease{Version: Version, ServiceType: service, JobID: "synthetic", Attempt: "attempt", Fence: "fence", AcceptanceRequired: true, SignedJobID: strings.Repeat("a", 64), RequestSHA256: strings.Repeat("b", 64)}
		lifetime := OfferLifetime(service)
		for _, tc := range []struct {
			ahead time.Duration
			ok    bool
		}{{lifetime, true}, {lifetime + 900*time.Millisecond, true}, {lifetime + OfferClockSkew, true}, {lifetime + OfferClockSkew + time.Second, false}, {0, false}, {-time.Second, false}} {
			offer.LeaseDeadline = now.Add(tc.ahead)
			offer.SettlementDeadline = offer.LeaseDeadline
			if err := ValidOffer(offer, now); (err == nil) != tc.ok {
				t.Fatalf("%s deadline %v ahead: err %v, want ok=%v", service, tc.ahead, err, tc.ok)
			}
		}
	}
}

func TestValidOfferLifetimePerService(t *testing.T) {
	now := time.Now()
	web := readLeaseFixture(t, "lease-web-offer.json")
	xRead := readLeaseFixture(t, "lease-x-pages10.json")
	xRead.VerifierToken = ""
	redditRead := readLeaseFixture(t, "lease-reddit.json")
	redditRead.VerifierToken = ""
	redditRead.AcceptanceRequired = true
	redditRead.SignedJobID = strings.Repeat("a", 64)
	redditRead.RequestSHA256 = strings.Repeat("b", 64)
	bare := Lease{Version: Version, ServiceType: "x_read", JobID: "synthetic", Attempt: "attempt", Fence: "fence", AcceptanceRequired: true, SignedJobID: strings.Repeat("a", 64), RequestSHA256: strings.Repeat("b", 64)}
	unknown := bare
	unknown.ServiceType = "unknown"
	if OfferLifetime("web") != 300*time.Second || OfferLifetime("x_read") != 300*time.Second || OfferLifetime("reddit_read") != 300*time.Second || OfferLifetime("unknown") != 0 {
		t.Fatal("lifetimes")
	}
	for _, tc := range []struct {
		offer Lease
		ahead time.Duration
		ok    bool
	}{
		{web, 298 * time.Second, true},
		{web, 300*time.Second + OfferClockSkew, true},
		{web, 300*time.Second + OfferClockSkew + time.Second, false},
		{xRead, 118 * time.Second, true},
		{xRead, 298 * time.Second, true},
		{xRead, 300*time.Second + OfferClockSkew, true},
		{xRead, 300*time.Second + OfferClockSkew + time.Second, false},
		{redditRead, 118 * time.Second, true},
		{redditRead, 298 * time.Second, true},
		{redditRead, 300*time.Second + OfferClockSkew, true},
		{redditRead, 300*time.Second + OfferClockSkew + time.Second, false},
		{bare, 121 * time.Second, true},
		{bare, 298 * time.Second, true},
		{bare, 306 * time.Second, false},
		{unknown, 60 * time.Second, false},
	} {
		tc.offer.LeaseDeadline = now.Add(tc.ahead)
		tc.offer.SettlementDeadline = tc.offer.LeaseDeadline
		if err := ValidOffer(tc.offer, now); (err == nil) != tc.ok {
			t.Fatalf("%s %v ahead: err %v, want ok=%v", tc.offer.ServiceType, tc.ahead, err, tc.ok)
		}
	}
}
