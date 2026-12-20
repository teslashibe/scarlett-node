package worker

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"strings"

	"github.com/teslashibe/scarlett-node/internal/diagnostics"
	"github.com/teslashibe/scarlett-node/internal/process"
)

// RedditTransport proves each public Reddit GET with scarlett-prover. MPC mode
// uses prove-reddit; Relay uses relay-reddit, where the verifier holds TLS keys
// and the node contributes only its hidden session values. The optional Proxy
// is the account's sticky HTTP CONNECT or SOCKS5 egress, sent on stdin only.
// Token minting and non-JSON browser bootstrap pages use Base, normally the
// same per-account egress transport. No other Reddit API call goes unproven.
type RedditTransport struct {
	Prover           string
	Verifier         string
	VerifierCA       string
	PlaintextFixture bool
	Token            string
	Relay            bool
	Base             http.RoundTripper
	Proxy            *xProxyInput
}

var errUnprovenRedditCall = errors.New("only public Reddit reads can be proven")

// redditRelayPolicy is the only keyed-relay proof this transport supports.
const redditRelayPolicy = "reddit-relay-v1"

func (t RedditTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Host
	www, oauth := host == "www.reddit.com", host == "oauth.reddit.com"
	if !www && !oauth {
		base := t.Base
		if base == nil {
			base = http.DefaultTransport
		}
		return base.RoundTrip(req)
	}
	if !redditPublicRead(req) {
		if www && redditBootstrap(req) {
			base := t.Base
			if base == nil {
				base = http.DefaultTransport
			}
			return base.RoundTrip(req)
		}
		return nil, fmt.Errorf("%w: %s %s", errUnprovenRedditCall, req.Method, req.URL.Path)
	}
	r := req.Clone(req.Context())
	r.Close = true
	r.Header.Set("Accept-Encoding", "gzip")
	deduplicateRedditCookies(r.Header)
	exchange := xExchange(req.Context())
	if exchange == 0 {
		exchange = 1
	}
	endEncode := diagnostics.Start(req.Context(), "request_encode", exchange)
	var raw bytes.Buffer
	if err := r.Write(&raw); err != nil {
		endEncode("error")
		return nil, err
	}
	input, err := json.Marshal(struct {
		Verifier         string       `json:"verifier"`
		VerifierCA       string       `json:"verifier_ca_file,omitempty"`
		PlaintextFixture bool         `json:"plaintext_fixture,omitempty"`
		Token            string       `json:"token"`
		Request          string       `json:"request"`
		Proxy            *xProxyInput `json:"proxy,omitempty"`
	}{t.Verifier, t.VerifierCA, t.PlaintextFixture, t.Token, base64.StdEncoding.EncodeToString(raw.Bytes()), t.Proxy})
	endEncode(diagnosticOutcome(req.Context(), err))
	if err != nil {
		return nil, err
	}
	command := "prove-reddit"
	if t.Relay {
		command = "relay-reddit"
	}
	cmd := exec.CommandContext(req.Context(), t.Prover, command)
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr limitedBuffer
	// Allow for base64 and metadata around the 5 MiB response.
	stdout.max, stderr.max = 12<<20, 16<<10
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	observe, err := beginProofObservation(req.Context())
	if err != nil {
		return nil, errors.New("proof traffic journal unavailable")
	}
	helperOK := false
	defer func() { observe(stdout.Bytes(), helperOK) }()
	endHelper := diagnostics.Start(req.Context(), "helper_wall", exchange)
	err = process.Run(cmd)
	endHelper(diagnosticOutcome(req.Context(), err))
	detail := helperStderr(req.Context(), exchange, stderr.String())
	if err != nil {
		return nil, fmt.Errorf("prover: %v: %s", err, detail)
	}
	helperOK = true
	helperDiagnostics(req.Context(), exchange, stdout.Bytes())
	endDecode := diagnostics.Start(req.Context(), "helper_stdout_decode", exchange)
	resp, err := readXHelperResponse(req, stdout.Bytes())
	endDecode(diagnosticOutcome(req.Context(), err))
	return resp, err
}

// Browser session token exchange and ordinary HTML bootstrap stay outside the
// public-read proof. API writes and unknown JSON reads never take this route.
func redditBootstrap(req *http.Request) bool {
	path := req.URL.EscapedPath()
	if path == "/svc/shreddit/token" {
		return true
	}
	if strings.HasPrefix(path, "/api/") {
		return false
	}
	return req.Method == http.MethodGet && !strings.HasSuffix(path, ".json") && path != "/svc/shreddit/search"
}

func redditPublicRead(req *http.Request) bool {
	if req.URL.Scheme != "https" || req.Method != http.MethodGet || (req.URL.Host != "www.reddit.com" && req.URL.Host != "oauth.reddit.com") {
		return false
	}
	path := req.URL.EscapedPath()
	if path == "/svc/shreddit/search" && req.URL.Host == "www.reddit.com" {
		return exactlyOneQuery(req, "q", true)
	}
	if req.URL.Host == "www.reddit.com" && redditHTMLPublicRead(req) {
		return true
	}
	if !exactlyOneQuery(req, "raw_json", false) || req.URL.Query().Get("raw_json") != "1" {
		return false
	}
	if path == "/search.json" {
		return exactlyOneQuery(req, "q", true)
	}
	if path == "/api/morechildren.json" {
		return true
	}
	if path == "/api/info" {
		if !exactlyOneQuery(req, "id", true) {
			return false
		}
		ids := strings.Split(req.URL.Query().Get("id"), ",")
		if len(ids) != 1 {
			return false
		}
		for _, id := range ids {
			if !strings.HasPrefix(id, "t3_") || !redditID(id[3:]) {
				return false
			}
		}
		return true
	}
	if redditCommentsPath(path) {
		return true
	}
	rest, ok := strings.CutPrefix(path, "/r/")
	if !ok {
		return false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || !redditPathSegment(parts[0]) {
		return false
	}
	switch parts[1] {
	case "search.json":
		return exactlyOneQuery(req, "q", true) && req.URL.Query().Get("restrict_sr") == "on"
	case "hot.json", "new.json", "top.json", "rising.json":
		return true
	default:
		return false
	}
}

func redditHTMLPublicRead(req *http.Request) bool {
	path := req.URL.EscapedPath()
	if path == "/search/" {
		return exactlyOneQuery(req, "q", true) && req.URL.Query().Get("type") == "posts"
	}
	if rest, ok := strings.CutPrefix(path, "/svc/shreddit/community-more-posts/"); ok {
		if rest != "hot/" && rest != "new/" && rest != "top/" && rest != "rising/" {
			return false
		}
		return exactlyOneQuery(req, "after", true) && exactlyOneQuery(req, "name", true) && req.URL.Query().Get("feedLength") == "0" && req.URL.Query().Get("t") == "DAY"
	}
	if rest, ok := strings.CutPrefix(path, "/comments/"); ok {
		if post, ok := strings.CutSuffix(rest, "/"); ok {
			return redditID(post)
		}
	}
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if part == "comment" && i+2 == len(parts)-1 && i > 1 {
			return redditID(parts[i+1])
		}
	}
	if len(parts) == 5 && parts[1] == "r" && redditPathSegment(parts[2]) {
		switch parts[3] {
		case "search":
			return parts[4] == "" && exactlyOneQuery(req, "q", true) && req.URL.Query().Get("type") == "posts" && req.URL.Query().Get("restrict_sr") == "on"
		case "hot", "new", "top", "rising":
			return parts[4] == ""
		}
	}
	if len(parts) == 6 && parts[1] == "r" && redditPathSegment(parts[2]) && parts[3] == "comments" && redditID(parts[4]) && parts[5] == "" {
		return true
	}
	if len(parts) == 7 && parts[1] == "r" && redditPathSegment(parts[2]) && parts[3] == "comments" && redditID(parts[4]) && parts[5] != "comment" && redditPathSegment(parts[5]) && parts[6] == "" {
		return true
	}
	return false
}

func redditCommentsPath(path string) bool {
	rest, ok := strings.CutPrefix(path, "/comments/")
	if !ok {
		return false
	}
	rest, ok = strings.CutSuffix(rest, ".json")
	if !ok {
		return false
	}
	parts := strings.Split(rest, "/")
	if len(parts) == 1 {
		return redditID(parts[0])
	}
	return len(parts) == 3 && parts[1] == "_" && redditID(parts[0]) && redditID(parts[2])
}

func redditID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func redditPathSegment(segment string) bool {
	if segment == "" || len(segment) > 128 {
		return false
	}
	for i := 0; i < len(segment); i++ {
		if segment[i] == '%' {
			if i+2 >= len(segment) || !isHexByte(segment[i+1]) || !isHexByte(segment[i+2]) {
				return false
			}
			i += 2
			continue
		}
		if !redditIDByte(segment[i]) {
			return false
		}
	}
	return true
}

func redditIDByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-'
}

func isHexByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

func exactlyOneQuery(req *http.Request, name string, nonempty bool) bool {
	values, ok := req.URL.Query()[name]
	return ok && len(values) == 1 && (!nonempty || values[0] != "")
}

// deduplicateRedditCookies collapses multiple Cookie lines or duplicate cookie
// names (for example when http.CookieJar appends a rotated session_tracker or
// loid from an earlier page's Set-Cookie alongside the session's initial
// Cookie header) into one Cookie header with each name appearing once, keeping
// the latest value so secret_spans never sees duplicate secret cookies.
func deduplicateRedditCookies(h http.Header) {
	lines := h.Values("Cookie")
	if len(lines) == 0 {
		return
	}
	var order []string
	values := make(map[string]string)
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			pair := strings.TrimSpace(part)
			if pair == "" {
				continue
			}
			eq := strings.IndexByte(pair, '=')
			if eq <= 0 {
				continue
			}
			name, val := strings.TrimSpace(pair[:eq]), pair[eq+1:]
			if name == "" {
				continue
			}
			if _, seen := values[name]; !seen {
				order = append(order, name)
			}
			values[name] = val
		}
	}
	if len(order) == 0 {
		h.Del("Cookie")
		return
	}
	out := make([]string, 0, len(order))
	for _, name := range order {
		out = append(out, name+"="+values[name])
	}
	h.Set("Cookie", strings.Join(out, "; "))
}
