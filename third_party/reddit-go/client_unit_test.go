package reddit

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Unit tests for pure client helpers — no REDDIT_TOKEN required.

func TestRedditAPIBodyError(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{"normal data response", `{"data":{"id":"abc","display_name":"golang"}}`, false},
		{"listing response", `{"kind":"Listing","data":{"children":[]}}`, false},
		{"no error key", `{"rules":[],"site_rules":[]}`, false},
		{"null error key", `{"error":null,"message":""}`, false},
		{"integer error code", `{"message":"Not Found","error":404}`, true},
		{"string error code", `{"message":"Forbidden","error":"forbidden"}`, true},
		{"rate-limit error body", `{"message":"Too Many Requests","error":429}`, true},
		{"empty body", `{}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := redditAPIBodyError("/r/test/about.json", []byte(tc.body))
			if (err != nil) != tc.wantErr {
				t.Errorf("redditAPIBodyError() = %v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func pacingTestClient(gap time.Duration, requests *atomic.Int32) *Client {
	return &Client{
		httpClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			requests.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("{}")),
			}, nil
		})},
		minGap: gap,
	}
}

func TestDoRequestCanceledBeforePacing(t *testing.T) {
	var requests atomic.Int32
	client := pacingTestClient(time.Hour, &requests)
	reserved := time.Now().Add(-time.Minute)
	client.lastReqAt = reserved

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := client.doRequest(ctx, http.MethodGet, "https://example.test", nil, "")

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("doRequest() error = %v, want context.Canceled", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("transport requests = %d, want 0", got)
	}
	if !client.lastReqAt.Equal(reserved) {
		t.Fatalf("lastReqAt changed from %v to %v", reserved, client.lastReqAt)
	}
}

func TestDoRequestCanceledDuringPacing(t *testing.T) {
	var requests atomic.Int32
	client := pacingTestClient(250*time.Millisecond, &requests)
	reserved := time.Now()
	client.lastReqAt = reserved

	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(20*time.Millisecond, cancel)
	defer timer.Stop()

	start := time.Now()
	_, err := client.doRequest(ctx, http.MethodGet, "https://example.test", nil, "")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("doRequest() error = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
		t.Fatalf("cancellation took %v, want less than pacing gap", elapsed)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("transport requests = %d, want 0", got)
	}
	if !client.lastReqAt.Equal(reserved) {
		t.Fatalf("lastReqAt changed from %v to %v", reserved, client.lastReqAt)
	}
}

func TestCanceledWaitDoesNotConsumePacingSlot(t *testing.T) {
	var requests atomic.Int32
	client := pacingTestClient(80*time.Millisecond, &requests)
	client.lastReqAt = time.Now()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.doRequest(ctx, http.MethodGet, "https://example.test/canceled", nil, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled doRequest() error = %v, want context.Canceled", err)
	}

	start := time.Now()
	resp, err := client.doRequest(context.Background(), http.MethodGet, "https://example.test/normal", nil, "")
	if err != nil {
		t.Fatalf("normal doRequest() error = %v", err)
	}
	resp.Body.Close()
	elapsed := time.Since(start)

	if got := requests.Load(); got != 1 {
		t.Fatalf("transport requests = %d, want 1", got)
	}
	if elapsed < 50*time.Millisecond {
		t.Fatalf("normal request waited %v, want pacing delay", elapsed)
	}
	if elapsed >= 150*time.Millisecond {
		t.Fatalf("normal request waited %v, canceled request likely consumed a slot", elapsed)
	}
}
