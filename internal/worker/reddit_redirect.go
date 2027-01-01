package worker

import (
	"net/http"
	"net/url"
	"strings"
)

func redditIsRedirectStatus(status int) bool {
	return status == http.StatusMovedPermanently ||
		status == http.StatusFound ||
		status == http.StatusTemporaryRedirect ||
		status == http.StatusPermanentRedirect
}

func redditASCIIEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func redditSubredditPathParts(path string) (sub, rest string, ok bool) {
	after, ok := strings.CutPrefix(path, "/r/")
	if !ok {
		return "", "", false
	}
	sub, rest, ok = strings.Cut(after, "/")
	if !ok || !validRedditSubreddit(sub) {
		return "", "", false
	}
	return sub, rest, true
}

func redditWithSubreddit(target, canonicalSub string) string {
	path, raw, hasQuery := strings.Cut(target, "?")
	sub, rest, ok := redditSubredditPathParts(path)
	if !ok || !validRedditSubreddit(canonicalSub) || !redditASCIIEqualFold(sub, canonicalSub) {
		return target
	}
	out := "/r/" + canonicalSub + "/" + rest
	if hasQuery {
		return out + "?" + raw
	}
	return out
}

func redditWithMorePostsName(target, canonicalSub string) string {
	path, raw, hasQuery := strings.Cut(target, "?")
	if !hasQuery || !strings.HasPrefix(path, "/svc/shreddit/community-more-posts/") || !validRedditSubreddit(canonicalSub) {
		return target
	}
	q, err := url.ParseQuery(raw)
	if err != nil || len(q["name"]) != 1 || !redditASCIIEqualFold(q.Get("name"), canonicalSub) {
		return target
	}
	q.Set("name", canonicalSub)
	return path + "?" + q.Encode()
}

func redditSupportsCanonicalSubredditRedirect(spec redditSpec) bool {
	if spec.Host != "www.reddit.com" {
		return false
	}
	return spec.Operation == "subreddit_listing" || spec.Operation == "subreddit_search"
}

func redditCanonicalSubredditMatch(spec redditSpec, fromReq, nextReq *http.Request) (string, bool) {
	if !redditSupportsCanonicalSubredditRedirect(spec) || fromReq == nil || nextReq == nil {
		return "", false
	}
	if nextReq.Method != http.MethodGet || nextReq.URL.Scheme != "https" || nextReq.URL.Host != "www.reddit.com" || nextReq.URL.User != nil || nextReq.URL.Fragment != "" {
		return "", false
	}
	if nextReq.URL.RawQuery != fromReq.URL.RawQuery || nextReq.URL.ForceQuery != fromReq.URL.ForceQuery {
		return "", false
	}
	wantSub, wantRest, ok := redditSubredditPathParts(fromReq.URL.EscapedPath())
	if !ok {
		return "", false
	}
	gotSub, gotRest, ok := redditSubredditPathParts(nextReq.URL.EscapedPath())
	if !ok {
		return "", false
	}
	if gotRest != wantRest || gotSub == wantSub || !redditASCIIEqualFold(gotSub, wantSub) {
		return "", false
	}
	if !redditPublicRead(nextReq) {
		return "", false
	}
	return gotSub, true
}

func redditCanonicalSubredditRedirect(spec redditSpec, req *http.Request, resp *http.Response) (string, string, bool) {
	location := resp.Header.Get("Location")
	if location == "" {
		return "", "", false
	}
	targetURL, err := req.URL.Parse(location)
	if err != nil {
		return "", "", false
	}
	nextReq, err := http.NewRequest(http.MethodGet, targetURL.String(), nil)
	if err != nil {
		return "", "", false
	}
	sub, ok := redditCanonicalSubredditMatch(spec, req, nextReq)
	if !ok {
		return "", "", false
	}
	return nextReq.URL.String(), sub, true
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

func redditCanonicalCommentRedirect(spec redditSpec, req *http.Request, resp *http.Response) (string, bool) {
	location := resp.Header.Get("Location")
	if location == "" {
		return "", false
	}
	targetURL, err := req.URL.Parse(location)
	if err != nil {
		return "", false
	}
	nextReq, err := http.NewRequest(http.MethodGet, targetURL.String(), nil)
	if err != nil || !redditCanonicalCommentHTMLMatch(spec, nextReq) {
		return "", false
	}
	return nextReq.URL.String(), true
}
