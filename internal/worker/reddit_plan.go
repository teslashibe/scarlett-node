package worker

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
)

const (
	maxRedditExchanges    = 10
	maxRedditAttempts     = 3 * maxRedditExchanges
	maxRedditListingLimit = 100
	maxRedditCommentLimit = 500
	maxRedditCommentDepth = 10
	maxRedditExpansionIDs = 100
)

var redditOperationMethods = map[string]string{
	"search":            "Search",
	"subreddit_search":  "SearchInSubreddit",
	"subreddit_listing": "SubredditListing",
	"post_info":         "PostInfo",
	"post_comments":     "PostComments",
}

var redditListingSorts = map[string]bool{"hot": true, "new": true, "top": true, "rising": true}
var redditSearchSorts = map[string]bool{"relevance": true, "hot": true, "top": true, "new": true, "comments": true}
var redditSearchTimes = map[string]bool{"hour": true, "day": true, "week": true, "month": true, "year": true, "all": true}
var redditCommentSorts = map[string]bool{"confidence": true, "top": true, "new": true, "controversial": true, "old": true, "qa": true}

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
		return true, c.XRelay && !RelayHalted()
	}
	return false, false
}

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

func validRedditCursor(after string) bool {
	id, ok := strings.CutPrefix(after, "t3_")
	if !ok || len(id) < 1 || len(id) > 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		if !(ch >= 'a' && ch <= 'z') && !(ch >= '0' && ch <= '9') {
			return false
		}
	}
	return true
}

func validRedditPublicRequest(r *coordinator.RedditRequest) bool {
	if r == nil {
		return false
	}
	if _, ok := redditOperationMethods[r.Operation]; !ok {
		return false
	}
	validQuery := utf8.ValidString(r.Query) && r.Query == strings.TrimSpace(r.Query) && len(r.Query) >= 1 && len(r.Query) <= 256 && !strings.ContainsAny(r.Query, "\x00\r\n")
	validSubreddit := validRedditSubredditName(r.Subreddit)
	validPost := len(r.PostID) >= 1 && len(r.PostID) <= 32
	for _, ch := range r.PostID {
		if !(ch >= 'a' && ch <= 'z') && !(ch >= '0' && ch <= '9') {
			validPost = false
		}
	}
	validSearchSort := r.Sort == "" || redditSearchSorts[r.Sort]
	validTime := r.Time == "" || redditSearchTimes[r.Time]
	validAfter := r.After == "" || validRedditCursor(r.After)
	switch r.Operation {
	case "search":
		return validQuery && r.Subreddit == "" && r.PostID == "" && validSearchSort && validTime && validAfter && r.Limit >= 1 && r.Limit <= maxRedditListingLimit && r.Depth == 0
	case "subreddit_search":
		return validQuery && validSubreddit && r.PostID == "" && validSearchSort && validTime && validAfter && r.Limit >= 1 && r.Limit <= maxRedditListingLimit && r.Depth == 0
	case "subreddit_listing":
		return validSubreddit && r.Query == "" && r.PostID == "" && redditListingSorts[r.Sort] && r.Time == "" && validAfter && r.Limit >= 1 && r.Limit <= maxRedditListingLimit && r.Depth == 0
	case "post_info":
		return validPost && r.Query == "" && r.Subreddit == "" && r.Sort == "" && r.Time == "" && r.After == "" && r.Limit == 0 && r.Depth == 0
	case "post_comments":
		return validPost && r.Query == "" && r.Subreddit == "" && redditCommentSorts[r.Sort] && r.Time == "" && r.After == "" && r.Limit >= 1 && r.Limit <= maxRedditCommentLimit && r.Depth >= 0 && r.Depth <= maxRedditCommentDepth
	}
	return false
}

func redditInitialTarget(r coordinator.RedditRequest) string {
	switch r.Operation {
	case "search", "subreddit_search":
		q := url.Values{"raw_json": {"1"}, "q": {r.Query}, "limit": {strconv.Itoa(r.Limit)}}
		if r.After != "" {
			q.Set("after", r.After)
		}
		if r.Sort != "" {
			q.Set("sort", r.Sort)
		}
		if r.Time != "" {
			q.Set("t", r.Time)
		}
		path := "/search.json"
		if r.Operation == "subreddit_search" {
			q.Set("restrict_sr", "on")
			path = "/r/" + url.PathEscape(r.Subreddit) + "/search.json"
		}
		return path + "?" + q.Encode()
	case "subreddit_listing":
		q := url.Values{"raw_json": {"1"}, "limit": {strconv.Itoa(r.Limit)}}
		if r.After != "" {
			q.Set("after", r.After)
		}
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

func redditStripCursor(target string) (string, string, bool) {
	path, raw, ok := strings.Cut(target, "?")
	if !ok {
		return target, "", true
	}
	name := "after"
	if path == "/search/" || path == "/svc/shreddit/search" || (strings.HasPrefix(path, "/r/") && strings.HasSuffix(path, "/search/")) {
		name = "cursor"
	}
	pairs := strings.Split(raw, "&")
	kept := make([]string, 0, len(pairs))
	var cursor string
	found := false
	for _, pair := range pairs {
		key, value, hasEq := strings.Cut(pair, "=")
		if hasEq && key == name {
			if found {
				return "", "", false
			}
			decoded, err := url.QueryUnescape(value)
			if err != nil {
				return "", "", false
			}
			if strings.HasPrefix(path, "/svc/shreddit/community-more-posts/") {
				rawBytes, err := base64.StdEncoding.DecodeString(decoded)
				if err != nil {
					return "", "", false
				}
				decoded = string(rawBytes)
			}
			if decoded == "" {
				return "", "", false
			}
			cursor = decoded
			found = true
			continue
		}
		kept = append(kept, pair)
	}
	if len(kept) == 0 {
		return path, cursor, true
	}
	return path + "?" + strings.Join(kept, "&"), cursor, true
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
	initialBase, _, ok := redditStripCursor(initial)
	if !ok {
		return plan, false
	}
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
		if i == 0 {
			if s.Target != initial || s.CursorFrom != nil {
				return plan, false
			}
			continue
		}
		if s.Target != initialBase || s.CursorFrom == nil || *s.CursorFrom != i-1 {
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

func redditHTMLAlternatives(target, cursor string) []string {
	req, ok := redditTargetRequest("www.reddit.com", target)
	if !ok {
		return nil
	}
	path := req.URL.EscapedPath()
	if path == "/search.json" || strings.HasPrefix(path, "/r/") && strings.HasSuffix(path, "/search.json") {
		q := req.URL.Query()
		effective := cursor
		if effective == "" {
			effective = q.Get("after")
		}
		q.Del("after")
		q.Del("count")
		q.Del("limit")
		q.Del("raw_json")
		if effective != "" {
			q.Set("cursor", effective)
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
			effective := cursor
			if effective == "" {
				effective = req.URL.Query().Get("after")
			}
			if effective == "" {
				return []string{"/r/" + parts[2] + "/" + sort + "/"}
			}
			subreddit, err := url.PathUnescape(parts[2])
			if err != nil {
				return nil
			}
			q := url.Values{
				"after":      {base64.StdEncoding.EncodeToString([]byte(effective))},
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
