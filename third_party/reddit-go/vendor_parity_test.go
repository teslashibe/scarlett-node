package reddit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestRateLimitWaitCallbackPreservesCancellation(t *testing.T) {
	var requests atomic.Int32
	client := pacingTestClient(time.Millisecond, &requests)
	reserved := time.Now()
	client.lastReqAt = reserved
	client.rlState = RateLimitState{
		Remaining:  0,
		Reset:      time.Now().Add(250 * time.Millisecond),
		RetryAfter: 250 * time.Millisecond,
	}

	called := make(chan RateLimitWait, 1)
	ctx, cancel := context.WithCancel(WithRateLimitWaitCallback(context.Background(), func(wait RateLimitWait) {
		called <- wait
	}))
	timer := time.AfterFunc(20*time.Millisecond, cancel)
	defer timer.Stop()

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
	select {
	case wait := <-called:
		if !wait.WaitUntil.After(time.Now()) {
			t.Fatalf("callback WaitUntil = %v, want future time", wait.WaitUntil)
		}
		if wait.WaitUntil.Location() != time.UTC {
			t.Fatalf("callback WaitUntil location = %v, want UTC", wait.WaitUntil.Location())
		}
	default:
		t.Fatal("rate-limit callback was not called")
	}
}

func TestContextAwareReadsPropagateCancellation(t *testing.T) {
	tests := []struct {
		name string
		call func(*Client, context.Context) error
	}{
		{
			name: "MeContext",
			call: func(client *Client, ctx context.Context) error {
				_, err := client.MeContext(ctx)
				return err
			},
		},
		{
			name: "PostCommentsContext",
			call: func(client *Client, ctx context.Context) error {
				_, _, err := client.PostCommentsContext(ctx, "abc123", nil)
				return err
			},
		},
		{
			name: "UserAboutContext",
			call: func(client *Client, ctx context.Context) error {
				_, err := client.UserAboutContext(ctx, "example")
				return err
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			client := pacingTestClient(time.Hour, &requests)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			if err := test.call(client, ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("%s error = %v, want context.Canceled", test.name, err)
			}
			if got := requests.Load(); got != 0 {
				t.Fatalf("transport requests = %d, want 0", got)
			}
		})
	}
}

func TestEditedUnmarshalJSON(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		edited bool
		at     time.Time
	}{
		{name: "false", input: "false"},
		{name: "true", input: "true", edited: true},
		{name: "epoch", input: "1720000000.5", edited: true, at: time.Unix(1720000000, 0)},
		{name: "null", input: "null"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var edited Edited
			if err := json.Unmarshal([]byte(test.input), &edited); err != nil {
				t.Fatalf("UnmarshalJSON(%s) error = %v", test.input, err)
			}
			if edited.Value != test.edited {
				t.Fatalf("Value = %v, want %v", edited.Value, test.edited)
			}
			if test.at.IsZero() {
				if edited.At != nil {
					t.Fatalf("At = %v, want nil", edited.At)
				}
			} else if edited.At == nil || !edited.At.Equal(test.at) {
				t.Fatalf("At = %v, want %v", edited.At, test.at)
			}
		})
	}
}

func TestSetChromeClientHints(t *testing.T) {
	headers := make(http.Header)
	setChromeClientHints(headers, defaultUserAgent)
	for _, name := range []string{"Sec-CH-UA", "Sec-CH-UA-Mobile", "Sec-CH-UA-Platform"} {
		if headers.Get(name) == "" {
			t.Fatalf("%s was not set for Chrome user agent", name)
		}
	}

	nonChrome := make(http.Header)
	setChromeClientHints(nonChrome, "reddit-go/1.0")
	if len(nonChrome) != 0 {
		t.Fatalf("non-Chrome headers = %v, want none", nonChrome)
	}
}
