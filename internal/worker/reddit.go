package worker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	reddit "github.com/teslashibe/reddit-go"
	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/diagnostics"
)

const (
	maxRedditExchanges    = 10
	maxRedditAttempts     = 3 * maxRedditExchanges
	maxRedditListingLimit = 100
	maxRedditCommentLimit = 500
	maxRedditCommentDepth = 10
	maxRedditExpansionIDs = 100
)

var errRedditAttemptBudget = errors.New("Reddit exchange attempt budget exhausted")

var redditOperationMethods = map[string]string{
	"search":            "Search",
	"subreddit_search":  "SearchInSubreddit",
	"subreddit_listing": "SubredditListing",
	"post_info":         "PostInfo",
	"post_comments":     "PostComments",
}

var redditListingSorts = map[string]bool{"hot": true, "new": true, "top": true, "rising": true}
var redditCommentSorts = map[string]bool{"confidence": true, "top": true, "new": true, "controversial": true, "old": true, "qa": true}

// Reddit serves reddit_read leases through reddit-go. Base carries only the
// session's sticky unproven bootstrap transport; Proof replaces the per-lease
// proving transport in tests. Every provider method is bound to the exact
// exchanges in the accepted plan.
type Reddit struct {
	Config config.Config
	Base   http.RoundTripper
	Proof  http.RoundTripper
	// MinRequestGap is a test hook. Zero keeps reddit-go's production pacing.
	MinRequestGap time.Duration
}

// redditSpec accepts the exact public proof shape. The legacy fields let the
// node decode scarlett#347's first Reddit catalog; validation converts that
// one exchange to the host/target shape the prover now requires.
type redditSpec struct {
	Operation    string         `json:"operation"`
	Host         string         `json:"host,omitempty"`
	Target       string         `json:"target,omitempty"`
	CursorFrom   *int           `json:"cursor_from,omitempty"`
	QueryID      string         `json:"query_id,omitempty"`
	Variables    map[string]any `json:"variables,omitempty"`
	Features     map[string]any `json:"features,omitempty"`
	FieldToggles map[string]any `json:"field_toggles,omitempty"`
}

type redditPlan struct {
	Type        string       `json:"type"`
	Exchanges   []redditSpec `json:"exchanges"`
	MaxAttempts int          `json:"max_attempts"`
	ProofMode   string       `json:"proof_mode,omitempty"`
	ProofPolicy string       `json:"proof_policy,omitempty"`
}

type redditLegacyVariables struct {
	Query     string `json:"query,omitempty"`
	Subreddit string `json:"subreddit,omitempty"`
	PostID    string `json:"postId,omitempty"`
	Sort      string `json:"sort,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Depth     int    `json:"depth,omitempty"`
}

func (p redditPlan) relay(c config.Config) (relay, ok bool) {
	switch {
	case (p.ProofMode == "" || p.ProofMode == "mpc") && p.ProofPolicy == "":
		return false, true
	case p.ProofMode == "relay" && p.ProofPolicy == redditRelayPolicy:
		// Reddit keyed relay follows the same operator trust choice as X. Keep
		// this as the single option-setting point if a separate Reddit relay
		// setting is introduced later.
		return true, c.XRelay && !RelayHalted()
	}
	return false, false
}

// RedditOfferServable rejects an unsupported proof mode before funded
// acceptance. Offers without their payload are judged again after acceptance.
func RedditOfferServable(c config.Config, payload json.RawMessage) bool {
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
	relay, ok := redditPlan{ProofMode: plan.ProofMode, ProofPolicy: plan.ProofPolicy}.relay(c)
	return ok && !(relay && RelayPaused())
}

func validRedditPublicRequest(r *coordinator.RedditRequest) bool {
	if r == nil {
		return false
	}
	if _, ok := redditOperationMethods[r.Operation]; !ok {
		return false
	}
	validQuery := utf8.ValidString(r.Query) && r.Query == strings.TrimSpace(r.Query) && len(r.Query) >= 1 && len(r.Query) <= 256 && !strings.ContainsAny(r.Query, "\x00\r\n")
	validSubreddit := len(r.Subreddit) >= 3 && len(r.Subreddit) <= 21
	for _, ch := range r.Subreddit {
		if ch != '_' && !(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') && !(ch >= '0' && ch <= '9') {
			validSubreddit = false
		}
	}
	validPost := len(r.PostID) >= 1 && len(r.PostID) <= 32
	for _, ch := range r.PostID {
		if !(ch >= 'a' && ch <= 'z') && !(ch >= '0' && ch <= '9') {
			validPost = false
		}
	}
	switch r.Operation {
	case "search":
		return validQuery && r.Subreddit == "" && r.PostID == "" && r.Sort == "" && r.Limit >= 1 && r.Limit <= maxRedditListingLimit && r.Depth == 0
	case "subreddit_search":
		return validQuery && validSubreddit && r.PostID == "" && r.Sort == "" && r.Limit >= 1 && r.Limit <= maxRedditListingLimit && r.Depth == 0
	case "subreddit_listing":
		return validSubreddit && r.Query == "" && r.PostID == "" && redditListingSorts[r.Sort] && r.Limit >= 1 && r.Limit <= maxRedditListingLimit && r.Depth == 0
	case "post_info":
		return validPost && r.Query == "" && r.Subreddit == "" && r.Sort == "" && r.Limit == 0 && r.Depth == 0
	case "post_comments":
		return validPost && r.Query == "" && r.Subreddit == "" && redditCommentSorts[r.Sort] && r.Limit >= 1 && r.Limit <= maxRedditCommentLimit && r.Depth >= 0 && r.Depth <= maxRedditCommentDepth
	}
	return false
}

func redditInitialTarget(r coordinator.RedditRequest) string {
	switch r.Operation {
	case "search", "subreddit_search":
		q := url.Values{"raw_json": {"1"}, "q": {r.Query}, "limit": {strconv.Itoa(r.Limit)}}
		path := "/search.json"
		if r.Operation == "subreddit_search" {
			q.Set("restrict_sr", "on")
			path = "/r/" + url.PathEscape(r.Subreddit) + "/search.json"
		}
		return path + "?" + q.Encode()
	case "subreddit_listing":
		q := url.Values{"raw_json": {"1"}, "limit": {strconv.Itoa(r.Limit)}}
		return "/r/" + url.PathEscape(r.Subreddit) + "/" + r.Sort + ".json?" + q.Encode()
	case "post_info":
		return "/api/info?" + url.Values{"id": {"t3_" + r.PostID}, "raw_json": {"1"}}.Encode()
	case "post_comments":
		q := url.Values{"raw_json": {"1"}, "sort": {r.Sort}, "limit": {strconv.Itoa(r.Limit)}}
		if r.Depth > 0 {
			q.Set("depth", strconv.Itoa(r.Depth))
		}
		return "/comments/" + url.PathEscape(r.PostID) + ".json?" + q.Encode()
	}
	return ""
}

func redditTargetRequest(host, target string) (*http.Request, bool) {
	if host != "www.reddit.com" || target == "" || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
		return nil, false
	}
	req, err := http.NewRequest(http.MethodGet, "https://www.reddit.com"+target, nil)
	if err != nil || req.URL.RequestURI() != target || !redditPublicRead(req) {
		return nil, false
	}
	return req, true
}

func redditSameQuery(target string, want url.Values) bool {
	_, raw, ok := strings.Cut(target, "?")
	if !ok {
		return len(want) == 0
	}
	q, err := url.ParseQuery(raw)
	return err == nil && reflect.DeepEqual(q, want)
}

func redditCommentExpansion(r coordinator.RedditRequest, target string) bool {
	req, ok := redditTargetRequest("www.reddit.com", target)
	if !ok {
		return false
	}
	path := req.URL.EscapedPath()
	initial := redditInitialTarget(r)
	_, initialRaw, _ := strings.Cut(initial, "?")
	initialQuery, _ := url.ParseQuery(initialRaw)
	if path == "/api/morechildren.json" {
		q := req.URL.Query()
		allowed := map[string]bool{"api_type": true, "children": true, "link_id": true, "limit_children": true, "raw_json": true, "sort": true, "depth": true}
		for key, values := range q {
			if !allowed[key] || len(values) != 1 {
				return false
			}
		}
		if q.Get("api_type") != "json" || q.Get("link_id") != "t3_"+r.PostID || q.Get("limit_children") != "false" || q.Get("raw_json") != "1" || q.Get("sort") != r.Sort {
			return false
		}
		if r.Depth > 0 && q.Get("depth") != strconv.Itoa(r.Depth) || r.Depth == 0 && q.Has("depth") {
			return false
		}
		ids := strings.Split(q.Get("children"), ",")
		if len(ids) < 1 || len(ids) > maxRedditExpansionIDs {
			return false
		}
		for _, id := range ids {
			if !redditID(id) {
				return false
			}
		}
		return true
	}
	if strings.Contains(path, "/_/") && redditCommentsPath(path) {
		return redditSameQuery(target, initialQuery)
	}
	parts := strings.Split(path, "/")
	for i := 0; i+4 < len(parts); i++ {
		if parts[i] == "comments" && parts[i+1] == r.PostID && parts[i+2] == "comment" && redditID(parts[i+3]) && i+5 == len(parts) && parts[i+4] == "" {
			initialQuery.Del("raw_json")
			return redditSameQuery(target, initialQuery)
		}
	}
	return false
}

func normalizeRedditPlan(r coordinator.RedditRequest, plan redditPlan) (redditPlan, bool) {
	if len(plan.Exchanges) < 1 || len(plan.Exchanges) > maxRedditExchanges {
		return plan, false
	}
	initial := redditInitialTarget(r)
	legacy := len(plan.Exchanges) == 1 && plan.Exchanges[0].Host == "" && plan.Exchanges[0].Target == ""
	if legacy {
		s := plan.Exchanges[0]
		if plan.MaxAttempts != 1 || s.Operation != redditOperationMethods[r.Operation] || s.QueryID != r.Operation || s.CursorFrom != nil || s.FieldToggles != nil || len(s.Features) != 1 || s.Features["raw_json"] != true {
			return plan, false
		}
		raw, err := json.Marshal(s.Variables)
		if err != nil {
			return plan, false
		}
		var variables redditLegacyVariables
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&variables) != nil || d.Decode(new(any)) != io.EOF {
			return plan, false
		}
		fromPlan := coordinator.RedditRequest{Operation: r.Operation, Query: variables.Query, Subreddit: variables.Subreddit, PostID: variables.PostID, Sort: variables.Sort, Limit: variables.Limit, Depth: variables.Depth}
		if fromPlan != r {
			return plan, false
		}
		plan.Exchanges[0] = redditSpec{Operation: r.Operation, Host: "www.reddit.com", Target: initial}
		plan.MaxAttempts = 2
	}
	if plan.MaxAttempts < 2*len(plan.Exchanges) || plan.MaxAttempts > maxRedditAttempts {
		return plan, false
	}
	for i, s := range plan.Exchanges {
		if s.Host != "www.reddit.com" || s.Operation != r.Operation || s.QueryID != "" || s.Variables != nil || s.Features != nil || s.FieldToggles != nil {
			return plan, false
		}
		if _, ok := redditTargetRequest(s.Host, s.Target); !ok {
			return plan, false
		}
		for j := 0; j < i; j++ {
			previous := plan.Exchanges[j]
			if previous.Operation == s.Operation && previous.Host == s.Host && previous.Target == s.Target && reflect.DeepEqual(previous.CursorFrom, s.CursorFrom) {
				return plan, false
			}
		}
		if r.Operation == "post_comments" {
			if s.CursorFrom != nil || i == 0 && s.Target != initial || i > 0 && !redditCommentExpansion(r, s.Target) {
				return plan, false
			}
			continue
		}
		if r.Operation == "post_info" {
			if len(plan.Exchanges) != 1 || s.Target != initial || s.CursorFrom != nil {
				return plan, false
			}
			continue
		}
		if s.Target != initial {
			return plan, false
		}
		if i == 0 && s.CursorFrom != nil || i > 0 && (s.CursorFrom == nil || *s.CursorFrom != i-1) {
			return plan, false
		}
	}
	return plan, true
}

func validateRedditLease(c config.Config, l coordinator.Lease) (redditPlan, time.Time, string) {
	var plan redditPlan
	request, requestErr := json.Marshal(l.RedditRequest)
	if !validRedditPublicRequest(l.RedditRequest) || requestErr != nil || l.ServiceType != "reddit_read" || l.Version != coordinator.Version || l.JobID == "" || l.SignedJobID == "" || l.Attempt == "" || l.Fence == "" || l.Profile != c.Profile || SHA(string(request)) != l.InputSHA256 || len(request) > c.MaxInputBytes || l.ModelID != "" || l.Prompt != "" || l.MaxInputTokens != 0 || l.MaxOutputTokens != 0 || len(l.CodexPayload) != 0 || len(l.XPayload) != 0 || len(l.WebPayload) != 0 || l.XRequest != nil || l.WebRequest != nil || len(l.RedditPayload) == 0 || len(l.RedditPayload) > 65536 || len(l.VerifierToken) != 64 || !isHex(l.VerifierToken) {
		return plan, time.Time{}, "invalid_lease"
	}
	if _, err := uniqueJSON(l.RedditPayload); err != nil {
		return plan, time.Time{}, "invalid_lease"
	}
	d := json.NewDecoder(bytes.NewReader(l.RedditPayload))
	d.UseNumber()
	d.DisallowUnknownFields()
	if d.Decode(&plan) != nil || d.Decode(new(any)) != io.EOF || plan.Type != "reddit.read" {
		return plan, time.Time{}, "invalid_lease"
	}
	if _, ok := plan.relay(c); !ok {
		return plan, time.Time{}, "invalid_lease"
	}
	plan, ok := normalizeRedditPlan(*l.RedditRequest, plan)
	if !ok {
		return plan, time.Time{}, "invalid_lease"
	}
	now := time.Now()
	deadline := l.LeaseDeadline
	if !deadline.After(now) || !l.SettlementDeadline.After(now) {
		return plan, time.Time{}, "expired"
	}
	if l.SettlementDeadline.Before(deadline) {
		deadline = l.SettlementDeadline
	}
	deadline = deadline.Add(-xReportMargin)
	if !deadline.After(now) {
		return plan, time.Time{}, "expired"
	}
	return plan, deadline, ""
}

// redditBinding admits one logical exchange at a time. Each exchange starts on
// its pinned JSON target, may auto-retry transient 5xx/proxy gateway failures
// within maxAttempts, and after a 403 may take reddit-go's exact derived HTML
// fallback (plus a single canonical permalink redirect on /comments/<id>/).
type redditBinding struct {
	specs            []redditSpec
	proof            http.RoundTripper
	maxAttempts      int
	mu               sync.Mutex
	next             int
	cursors          map[int]string
	triedHTML        bool
	redirected       bool
	blocked          bool
	sent             int
	done             int
	totalSent        int
	verifierAttempts int
	lastHTTP         int
	retryAfter       time.Duration
}

func (b *redditBinding) noteCursor(index int, cursor string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cursors == nil {
		b.cursors = make(map[int]string)
	}
	b.cursors[index] = cursor
}

func redditJSONMatch(spec redditSpec, cursor string, req *http.Request) bool {
	if req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != spec.Host || req.URL.User != nil {
		return false
	}
	if spec.CursorFrom == nil {
		return req.URL.RequestURI() == spec.Target
	}
	if cursor == "" {
		return false
	}
	u := *req.URL
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["after"]) != 1 || q.Get("after") != cursor {
		return false
	}
	q.Del("after")
	u.RawQuery = q.Encode()
	return u.RequestURI() == spec.Target
}

func redditHTMLAlternatives(target, cursor string) []string {
	req, ok := redditTargetRequest("www.reddit.com", target)
	if !ok {
		return nil
	}
	path := req.URL.EscapedPath()
	if path == "/search.json" || strings.HasPrefix(path, "/r/") && strings.HasSuffix(path, "/search.json") {
		q := req.URL.Query()
		q.Del("after")
		q.Del("count")
		q.Del("limit")
		q.Del("raw_json")
		if cursor != "" {
			q.Set("cursor", cursor)
		} else {
			q.Del("cursor")
		}
		q.Set("type", "posts")
		return []string{strings.TrimSuffix(path, ".json") + "/?" + q.Encode()}
	}
	parts := strings.Split(path, "/")
	if len(parts) == 4 && parts[1] == "r" && redditPathSegment(parts[2]) {
		sort := strings.TrimSuffix(parts[3], ".json")
		if sort != parts[3] && redditListingSorts[sort] {
			if cursor == "" {
				return []string{"/r/" + parts[2] + "/" + sort + "/"}
			}
			subreddit, err := url.PathUnescape(parts[2])
			if err != nil {
				return nil
			}
			q := url.Values{
				"after":      {base64.StdEncoding.EncodeToString([]byte(cursor))},
				"feedLength": {"0"},
				"name":       {subreddit},
				"t":          {"DAY"},
			}
			return []string{"/svc/shreddit/community-more-posts/" + sort + "/?" + q.Encode()}
		}
	}
	if path == "/api/info" && cursor == "" {
		id := req.URL.Query().Get("id")
		if strings.HasPrefix(id, "t3_") {
			return []string{"/comments/" + strings.TrimPrefix(id, "t3_") + "/"}
		}
	}
	if strings.HasPrefix(path, "/comments/") && strings.HasSuffix(path, ".json") && !strings.Contains(path, "/_/") && cursor == "" {
		q := req.URL.Query()
		q.Del("raw_json")
		post := strings.TrimSuffix(strings.TrimPrefix(path, "/comments/"), ".json")
		alt := "/comments/" + post + "/"
		if encoded := q.Encode(); encoded != "" {
			alt += "?" + encoded
		}
		return []string{alt}
	}
	return nil
}

func redditHTMLMatch(spec redditSpec, cursor string, req *http.Request) bool {
	if spec.Host != "www.reddit.com" || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "www.reddit.com" || req.URL.User != nil {
		return false
	}
	got := req.URL.RequestURI()
	for _, alt := range redditHTMLAlternatives(spec.Target, cursor) {
		if got == alt {
			return true
		}
	}
	return false
}

func redditSupportsCanonicalCommentRedirect(spec redditSpec) bool {
	if spec.Host != "www.reddit.com" || spec.CursorFrom != nil {
		return false
	}
	return spec.Operation == "post_info" || spec.Operation == "post_comments"
}

func redditCanonicalCommentHTMLMatch(spec redditSpec, req *http.Request) bool {
	if !redditSupportsCanonicalCommentRedirect(spec) || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "www.reddit.com" || req.URL.User != nil {
		return false
	}
	specReq, ok := redditTargetRequest("www.reddit.com", spec.Target)
	if !ok {
		return false
	}
	var wantPost string
	wantQuery := url.Values{}
	switch spec.Operation {
	case "post_info":
		if specReq.URL.EscapedPath() != "/api/info" {
			return false
		}
		wantPost = strings.TrimPrefix(specReq.URL.Query().Get("id"), "t3_")
	case "post_comments":
		specPath := specReq.URL.EscapedPath()
		if !strings.HasPrefix(specPath, "/comments/") || !strings.HasSuffix(specPath, ".json") || strings.Contains(specPath, "/_/") {
			return false
		}
		wantPost = strings.TrimSuffix(strings.TrimPrefix(specPath, "/comments/"), ".json")
		wantQuery = specReq.URL.Query()
		wantQuery.Del("raw_json")
	default:
		return false
	}
	parts := strings.Split(req.URL.EscapedPath(), "/")
	validPath := (len(parts) == 6 && parts[1] == "r" && redditPathSegment(parts[2]) && parts[3] == "comments" && parts[4] == wantPost && parts[5] == "") ||
		(len(parts) == 7 && parts[1] == "r" && redditPathSegment(parts[2]) && parts[3] == "comments" && parts[4] == wantPost && parts[5] != "comment" && redditPathSegment(parts[5]) && parts[6] == "")
	if !validPath {
		return false
	}
	return redditSameQuery(req.URL.RequestURI(), wantQuery)
}

func redditRetryableStatus(status int) bool {
	return status == http.StatusInternalServerError ||
		status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout
}

func redditPreVerifierProxyError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"egress proxy", "proxyconnect", "socks connect",
		"general socks server failure", "socks5 proxy",
		"public read host unreachable",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

func redditTransientTransportError(err error) bool {
	if redditPreVerifierProxyError(err) {
		return true
	}
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"bad gateway", "service unavailable", "gateway timeout",
		"socks5", "connection reset", "connection refused",
		"broken pipe", "eof", "tls handshake timeout",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// A refusal may include a hold even when it is not an HTTP 429.
func redditRetryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(value); err == nil && when.After(now) {
		return when.Sub(now)
	}
	return 0
}

func (b *redditBinding) roundTrip(req *http.Request) (*http.Response, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.next >= len(b.specs) || b.blocked {
		return nil, errUnprovenRedditCall
	}
	spec := b.specs[b.next]
	cursor := ""
	if spec.CursorFrom != nil {
		cursor = b.cursors[*spec.CursorFrom]
	}
	var matched bool
	switch {
	case !b.triedHTML:
		matched = redditJSONMatch(spec, cursor, req)
	case !b.redirected:
		matched = redditHTMLMatch(spec, cursor, req)
	default:
		matched = redditCanonicalCommentHTMLMatch(spec, req)
	}
	if !matched {
		return nil, errUnprovenRedditCall
	}
	if b.totalSent >= maxRedditAttempts || (b.maxAttempts > 0 && b.verifierAttempts >= b.maxAttempts) {
		return nil, errRedditAttemptBudget
	}
	b.blocked = true
	b.sent++
	b.totalSent++
	ordinal := b.totalSent
	req = req.WithContext(withXExchange(req.Context(), ordinal))
	response, err := b.proof.RoundTrip(req)
	b.done++
	b.lastHTTP = 0
	if err != nil {
		if !redditPreVerifierProxyError(err) {
			b.verifierAttempts++
		}
		if redditTransientTransportError(err) {
			b.blocked = false
		}
		return nil, err
	}
	b.verifierAttempts++
	b.lastHTTP = response.StatusCode
	switch {
	case response.StatusCode == http.StatusOK:
		b.next++
		b.blocked = false
		b.triedHTML = false
		b.redirected = false
	case response.StatusCode == http.StatusForbidden:
		b.retryAfter = redditRetryAfter(response.Header.Get("Retry-After"), time.Now())
		if !b.triedHTML && len(redditHTMLAlternatives(spec.Target, cursor)) > 0 {
			b.triedHTML = true
			b.blocked = false
		}
	case (response.StatusCode == http.StatusMovedPermanently || response.StatusCode == http.StatusFound || response.StatusCode == http.StatusTemporaryRedirect || response.StatusCode == http.StatusPermanentRedirect) && b.triedHTML && !b.redirected && redditSupportsCanonicalCommentRedirect(spec):
		b.redirected = true
		b.blocked = false
	case redditRetryableStatus(response.StatusCode):
		b.blocked = false
	}
	return response, nil
}

func (b *redditBinding) fulfilled() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.next
}

func (b *redditBinding) idle() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sent == b.done
}

func redditProxyInput(raw string) (*xProxyInput, bool) {
	if raw == "" {
		return nil, true
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" && u.Scheme != "socks5" || u.Host == "" {
		return nil, false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || u.Hostname() == "" {
		return nil, false
	}
	proxy := &xProxyInput{Scheme: u.Scheme, Host: u.Hostname(), Port: port}
	if u.User != nil {
		password, _ := u.User.Password()
		proxy.Authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+password))
	}
	return proxy, true
}

func redditEgressTransport(raw string) http.RoundTripper {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(u)
	return transport
}

func (w Reddit) transport(session RedditSession, token string, relay bool) (http.RoundTripper, string, error) {
	proxyURL := session.Proxy
	if proxyURL == "" && w.Config.RedditEgressProxy != nil {
		proxyURL = w.Config.RedditEgressProxy.ForRedditAccount(w.Config.LocalAccountID).URL()
	}
	proxy, ok := redditProxyInput(proxyURL)
	if !ok {
		return nil, "", errors.New("invalid Reddit sticky proxy")
	}
	base := w.Base
	if base == nil {
		base = redditEgressTransport(proxyURL)
	}
	if w.Proof != nil {
		return w.Proof, proxyURL, nil
	}
	return RedditTransport{Prover: w.Config.Prover, Verifier: w.Config.Verifier, VerifierCA: w.Config.VerifierCA, PlaintextFixture: w.Config.VerifierPlaintextFixture, Token: token, Relay: relay, Base: base, Proxy: proxy}, proxyURL, nil
}

// Run serves one accepted Reddit plan on its pinned account. The coordinator
// reads the verifier's response copies; no Reddit response is submitted here.
func (w Reddit) Run(ctx context.Context, l coordinator.Lease) string {
	plan, deadline, code := validateRedditLease(w.Config, l)
	if code != "" {
		return code
	}
	relay, ok := plan.relay(w.Config)
	relayed := relay && ok
	if relayed && !RelayRestUntil().IsZero() {
		return "service_unavailable"
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	session, stamp, err := readRedditSession(w.Config.RedditSession)
	if err != nil || w.Config.ExpectedRedditStamp != "" && stamp != w.Config.ExpectedRedditStamp {
		return "auth_required"
	}
	proof, _, err := w.transport(session, l.VerifierToken, relayed)
	if err != nil {
		return "auth_required"
	}
	binding := &redditBinding{specs: plan.Exchanges, proof: proof, maxAttempts: plan.MaxAttempts}
	client := reddit.New(&reddit.Options{
		Token: session.Token, Cookies: session.Cookies,
		Transport:          &redditSwitchboard{binding: binding},
		MinRequestGap:      w.MinRequestGap,
		PublicHTMLFallback: true,
	})
	ctx = reddit.WithRateLimitWaitCallback(ctx, func(wait reddit.RateLimitWait) {
		w.limited(time.Until(wait.WaitUntil))
	})
	code, err = w.read(ctx, client, *l.RedditRequest, binding)
	if err == nil && code == "" && binding.fulfilled() != len(plan.Exchanges) {
		code = "reddit_incomplete"
	}
	binding.mu.Lock()
	sent, status, wait := binding.totalSent, binding.lastHTTP, binding.retryAfter
	binding.mu.Unlock()
	if wait > 0 && w.Config.AccountCooldown != nil {
		w.Config.AccountCooldown(wait)
	}
	if observe := w.Config.ObserveRedditRead; observe != nil && sent > 0 {
		observe(l.RedditRequest.Operation, status, err == nil && code == "" && status == http.StatusOK)
	}
	if err == nil {
		return code
	}
	if relayed && ctx.Err() != nil && !binding.idle() {
		if misuse, unopened := relayVerdict(err.Error()); !misuse && !unopened {
			noteRelayUnopened()
			return "execution_uncertain"
		}
	}
	return w.failure(ctx, err, client)
}

type redditSwitchboard struct{ binding *redditBinding }

func (s *redditSwitchboard) RoundTrip(req *http.Request) (*http.Response, error) {
	return s.binding.roundTrip(req)
}

func (w Reddit) limited(wait time.Duration) string {
	if w.Config.AccountCooldown != nil {
		w.Config.AccountCooldown(wait)
	}
	return "reddit_rate_limited"
}

func (w Reddit) read(ctx context.Context, client *reddit.Client, request coordinator.RedditRequest, binding *redditBinding) (string, error) {
	page := func() (string, bool) {
		state := client.RateLimit()
		if state.IsLimited() {
			wait := state.ResetIn()
			if state.RetryAfter > wait {
				wait = state.RetryAfter
			}
			if deadline, ok := ctx.Deadline(); ok && wait >= time.Until(deadline) {
				return w.limited(wait), false
			}
		}
		return "", true
	}
	switch request.Operation {
	case "post_info":
		pageCtx := withXExchange(ctx, binding.totalSent+1)
		end := diagnostics.Start(pageCtx, "page_wall", binding.totalSent+1)
		_, err := client.PostInfoContext(pageCtx, request.PostID)
		end(diagnosticOutcome(pageCtx, err))
		return "", err
	case "post_comments":
		pageCtx := withXExchange(ctx, binding.totalSent+1)
		end := diagnostics.Start(pageCtx, "page_wall", binding.totalSent+1)
		// reddit-go uses zero for its default expansion budget.
		remaining := len(binding.specs) - 1
		if remaining == 0 {
			remaining = -1
		}
		post, comments, err := client.PostCommentsContext(pageCtx, request.PostID, &reddit.PostCommentsOptions{
			Sort: request.Sort, Limit: request.Limit, Depth: request.Depth,
			MaxMoreRequests: remaining,
		})
		end(diagnosticOutcome(pageCtx, err))
		if err != nil {
			return "", err
		}
		focal := "t3_" + request.PostID
		if post == nil || post.ID != request.PostID || post.Fullname != "" && post.Fullname != focal {
			return "reddit_incomplete", nil
		}
		for _, comment := range comments {
			if comment.LinkID != focal || comment.ID == "" || comment.Fullname != "" && comment.Fullname != "t1_"+comment.ID {
				return "reddit_incomplete", nil
			}
		}
		return "", nil
	case "search", "subreddit_search", "subreddit_listing":
		cursor := ""
		pages := len(binding.specs)
		for i := 0; i < pages; i++ {
			if code, ok := page(); !ok {
				return code, nil
			}
			pageCtx := withXExchange(ctx, binding.totalSent+1)
			end := diagnostics.Start(pageCtx, "page_wall", binding.totalSent+1)
			var listing *reddit.PostListing
			var err error
			switch request.Operation {
			case "search":
				listing, err = client.SearchContext(pageCtx, request.Query, reddit.SearchOptions{Limit: request.Limit, After: cursor})
			case "subreddit_search":
				listing, err = client.SearchInSubredditContext(pageCtx, request.Subreddit, request.Query, reddit.SearchOptions{Limit: request.Limit, After: cursor})
			case "subreddit_listing":
				switch request.Sort {
				case "hot":
					listing, err = client.SubredditHotContext(pageCtx, request.Subreddit, request.Limit, cursor)
				case "new":
					listing, err = client.SubredditNewContext(pageCtx, request.Subreddit, request.Limit, cursor)
				case "top":
					listing, err = client.SubredditTopContext(pageCtx, request.Subreddit, request.Limit, cursor)
				case "rising":
					listing, err = client.SubredditRisingContext(pageCtx, request.Subreddit, request.Limit, cursor)
				}
			}
			end(diagnosticOutcome(pageCtx, err))
			if err != nil {
				return "", err
			}
			if binding.fulfilled() != i+1 {
				return "reddit_incomplete", nil
			}
			if listing == nil || i+1 < pages && listing.After == "" {
				return "reddit_incomplete", nil
			}
			if listing != nil {
				cursor = listing.After
				binding.noteCursor(i, cursor)
			}
		}
	}
	return "", nil
}

func redditFailure(ctx context.Context, err error) string {
	var misuse, unopened bool
	if err != nil {
		misuse, unopened = relayVerdict(err.Error())
	}
	if misuse {
		HaltRelay(relayMisuseMarker)
		return "relay_misuse"
	}
	if unopened {
		noteRelayUnopened()
		return "execution_uncertain"
	}
	if ctx.Err() != nil {
		return "expired"
	}
	if errors.Is(err, errUnprovenRedditCall) {
		return "invalid_lease"
	}
	if errors.Is(err, reddit.ErrRateLimited) {
		return "reddit_rate_limited"
	}
	if errors.Is(err, reddit.ErrUnauthorized) {
		return "auth_required"
	}
	return "reddit_request_failed"
}

func (w Reddit) failure(ctx context.Context, err error, client *reddit.Client) string {
	if errors.Is(err, reddit.ErrRateLimited) {
		state := client.RateLimit()
		wait := state.ResetIn()
		if state.RetryAfter > wait {
			wait = state.RetryAfter
		}
		w.limited(wait)
	}
	return redditFailure(ctx, err)
}
