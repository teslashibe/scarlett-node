package x

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Typed writes and XChat reads use their own no-redirect clients, but they
// still go through the identity domain's atomic dispatch: an exhausted window
// refuses them before any HTTP, and a sent request debits the shared quota.
func TestTypedWritesAndXChatReadsDebitTheSharedDomain(t *testing.T) {
	var calls int
	transport := observerFixtureTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"data":{}}`)), Request: r}, nil
	})
	newClient := func(p *RequestPacing) *Client {
		return &Client{pacing: p, httpClient: &http.Client{Transport: transport}, cookies: Cookies{AuthToken: "synthetic-auth", CT0: "synthetic-csrf"}}
	}

	exhausted := &RequestPacing{}
	exhausted.observe(RateLimitState{Limit: 50, Remaining: 0, Reset: time.Now().Add(time.Hour)}, true, true, true)
	c := newClient(exhausted)
	// The send waits for the reset; a caller that cannot wait sends nothing.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, notSent, err := c.sendOnce(ctx, http.MethodPost, baseURL+"/i/api/graphql/q/FavoriteTweet", "application/json", []byte(`{}`))
	if !notSent || !errors.Is(err, context.DeadlineExceeded) || calls != 0 {
		t.Fatal("an exhausted window let a typed write out", notSent, err, calls)
	}
	if _, err := c.chatGET(ctx, chatHistoryPath, map[string]any{}); err == nil || calls != 0 {
		t.Fatal("an exhausted window let an XChat read out", err, calls)
	}
	// Dispatch itself refuses an exhausted window before any HTTP.
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/i/api/graphql/q/FavoriteTweet", nil)
	if _, err := c.dispatchWith(c.noRedirectClient(), req); !errors.Is(err, errWriteNotAttempted) || !errors.Is(err, ErrRateLimited) || calls != 0 {
		t.Fatal("dispatch spent an exhausted window", err, calls)
	}
	if exhausted.RateLimit().Remaining != 0 {
		t.Fatal("a refused send changed the shared quota")
	}

	shared := &RequestPacing{}
	shared.observe(RateLimitState{Limit: 100, Remaining: 50, Reset: time.Now().Add(time.Hour)}, true, true, true)
	c = newClient(shared)
	if _, notSent, err := c.sendOnce(context.Background(), http.MethodGet, baseURL+"/i/api/graphql/q/TweetResultByRestId", "", nil); notSent || err != nil || calls != 1 {
		t.Fatal("typed send failed", notSent, err, calls)
	}
	if got := shared.RateLimit().Remaining; got != 49 {
		t.Fatal("a typed send did not debit the shared quota", got)
	}
}
