package worker

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

// fakeRedditProver checks the exact helper command and serialized request,
// then returns a gzipped response echoing its request line.
func fakeRedditProver(mode string) {
	var in struct {
		Verifier, Token, Request string
		Proxy                    *xProxyInput
	}
	data, _ := io.ReadAll(os.Stdin)
	_ = json.Unmarshal(data, &in)
	raw, err := base64.StdEncoding.DecodeString(in.Request)
	req := string(raw)
	command := "prove-reddit"
	if mode == "redditrelay" {
		command = "relay-reddit"
	}
	if mode == "redditfail" || err != nil || len(os.Args) != 2 || os.Args[1] != command || in.Verifier != "verifier:7047" || len(in.Token) != 64 ||
		(mode == "redditproxy" || mode == "redditrelay") && (in.Proxy == nil || in.Proxy.Scheme != "socks5" || in.Proxy.Host != "proxy.example" || in.Proxy.Port != 8080 || in.Proxy.Authorization != "Basic secret") ||
		!strings.HasPrefix(req, "GET /") || !strings.Contains(req, "\r\nConnection: close\r\n") ||
		!strings.Contains(req, "\r\nAccept-Encoding: gzip\r\n") || !strings.HasSuffix(req, "\r\n\r\n") {
		fmt.Fprintln(os.Stderr, "bad prove-reddit input")
		os.Exit(1)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	fmt.Fprintf(zw, `{"echo":%q}`, strings.SplitN(req, "\r\n", 2)[0])
	zw.Close()
	resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", gz.Len(), gz.String())
	summary := map[string]any{"status": "proof_sent", "response": base64.StdEncoding.EncodeToString([]byte(resp))}
	out, _ := json.Marshal(summary)
	fmt.Println(string(out))
	os.Exit(0)
}

func TestRedditTransportPublicReads(t *testing.T) {
	t.Setenv("SCARLETT_FAKE_PROVER", "reddit")
	client := &http.Client{Transport: RedditTransport{Prover: os.Args[0], Verifier: "verifier:7047", Token: strings.Repeat("ab", 32)}}
	for _, read := range []string{
		"https://www.reddit.com/search.json?limit=2&q=rust&raw_json=1",
		"https://oauth.reddit.com/search.json?limit=2&q=rust&raw_json=1",
		"https://www.reddit.com/r/go%2Flang/search.json?limit=2&q=proof&raw_json=1&restrict_sr=on",
		"https://www.reddit.com/r/golang/new.json?limit=2&raw_json=1",
		"https://www.reddit.com/r/golang/top.json?after=t3_next&limit=2&raw_json=1",
		"https://www.reddit.com/api/info?id=t3_abc123&raw_json=1",
		"https://www.reddit.com/comments/abc123.json?limit=10&raw_json=1",
		"https://www.reddit.com/comments/abc123/_/def456.json?raw_json=1",
		"https://www.reddit.com/api/morechildren.json?children=abc&link_id=t3_post&raw_json=1",
		"https://www.reddit.com/svc/shreddit/search?q=rust&type=link",
		"https://www.reddit.com/search/?q=rust&type=posts",
		"https://www.reddit.com/r/golang/search/?q=rust&restrict_sr=on&type=posts",
		"https://www.reddit.com/r/golang/hot/",
		"https://www.reddit.com/svc/shreddit/community-more-posts/hot/?after=dDNfbmV4dA%3D%3D&feedLength=0&name=golang&t=DAY",
		"https://www.reddit.com/comments/post/",
		"https://www.reddit.com/r/golang/comments/post/comment/root/?depth=4&limit=2&sort=old",
	} {
		resp, err := client.Get(read)
		if err != nil {
			t.Fatalf("%s: %v", read, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(body), `"echo":"GET /`) || resp.Header.Get("Content-Encoding") != "" {
			t.Fatalf("%s: body %q, headers %v", read, body, resp.Header)
		}
	}
}

func TestRedditTransportBootstrapAndRefusals(t *testing.T) {
	var passed []string
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		passed = append(passed, r.Method+" "+r.URL.String())
		return &http.Response{StatusCode: 204, Body: http.NoBody, Request: r}, nil
	})
	client := &http.Client{Transport: RedditTransport{Prover: os.Args[0], Verifier: "verifier:7047", Token: strings.Repeat("ab", 32), Base: base}}
	t.Setenv("SCARLETT_FAKE_PROVER", "reddit")
	for _, bootstrap := range []string{
		"https://www.reddit.com/svc/shreddit/token",
		"https://www.reddit.com/",
		"https://example.com/search.json?q=x&raw_json=1",
	} {
		if _, err := client.Get(bootstrap); err != nil {
			t.Fatalf("bootstrap %s: %v", bootstrap, err)
		}
	}
	if len(passed) != 3 {
		t.Fatalf("base calls %v", passed)
	}
	for _, refused := range []*http.Request{
		mustRequest(t, http.MethodPost, "https://www.reddit.com/api/submit"),
		mustRequest(t, http.MethodGet, "https://www.reddit.com/r/rust/about.json?raw_json=1"),
		mustRequest(t, http.MethodGet, "https://oauth.reddit.com/api/info?id=t1_comment&raw_json=1"),
		mustRequest(t, http.MethodGet, "https://www.reddit.com/api/info?id=t3_one,t3_two&raw_json=1"),
		mustRequest(t, http.MethodGet, "https://www.reddit.com/search.json?q=x"),
		mustRequest(t, http.MethodGet, "https://www.reddit.com/search.json?q=x&q=y&raw_json=1"),
	} {
		if _, err := client.Do(refused); !errors.Is(err, errUnprovenRedditCall) {
			t.Fatalf("%s %s: err %v, want refusal", refused.Method, refused.URL.Path, err)
		}
	}
	t.Setenv("SCARLETT_FAKE_PROVER", "redditfail")
	if _, err := client.Get("https://www.reddit.com/search.json?q=x&raw_json=1"); err == nil || !strings.Contains(err.Error(), "bad prove-reddit input") {
		t.Fatalf("helper failure: %v", err)
	}
}

func TestRedditTransportRelayAndStickyProxy(t *testing.T) {
	read := "https://www.reddit.com/search.json?q=x&raw_json=1"
	transport := RedditTransport{Prover: os.Args[0], Verifier: "verifier:7047", Token: strings.Repeat("ab", 32), Relay: true, Proxy: &xProxyInput{Scheme: "socks5", Host: "proxy.example", Port: 8080, Authorization: "Basic secret"}}
	client := &http.Client{Transport: transport}
	t.Setenv("SCARLETT_FAKE_PROVER", "redditrelay")
	// redditrelay also checks the proxy fields, so keyed relay keeps the same
	// sticky account egress as MPC rather than falling back to a direct dial.
	transport.Proxy = &xProxyInput{Scheme: "socks5", Host: "proxy.example", Port: 8080, Authorization: "Basic secret"}
	if resp, err := client.Get(read); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}
	t.Setenv("SCARLETT_FAKE_PROVER", "reddit")
	if _, err := client.Get(read); err == nil {
		t.Fatal("relay transport ran the MPC command")
	}
	transport.Relay = false
	t.Setenv("SCARLETT_FAKE_PROVER", "redditrelay")
	if _, err := (&http.Client{Transport: transport}).Get(read); err == nil {
		t.Fatal("MPC transport ran the relay command")
	}
	t.Setenv("SCARLETT_FAKE_PROVER", "redditproxy")
	transport.Proxy = &xProxyInput{Scheme: "socks5", Host: "proxy.example", Port: 8080, Authorization: "Basic secret"}
	if resp, err := (&http.Client{Transport: transport}).Get(read); err != nil {
		t.Fatalf("sticky proxy input missing: %v", err)
	} else {
		resp.Body.Close()
	}
}
