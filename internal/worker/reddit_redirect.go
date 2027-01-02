package worker

import (
	"net/http"
	"net/url"
	"strings"
)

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

func redditSupportsCanonicalSubredditRedirect(spec redditSpec) bool {
	return spec.Host == "www.reddit.com" && (spec.Operation == "subreddit_listing" || spec.Operation == "subreddit_search")
}

func asciiEqualFold(a, b string) bool {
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

func validRedditSubredditSegment(segment string) bool {
	if segment == "" || len(segment) > 128 {
		return false
	}
	for i := 0; i < len(segment); i++ {
		if !redditIDByte(segment[i]) {
			return false
		}
	}
	return true
}

func redditSubredditPath(path string) (string, string, bool) {
	rest, ok := strings.CutPrefix(path, "/r/")
	if !ok {
		return "", "", false
	}
	sub, suffix, ok := strings.Cut(rest, "/")
	if !ok || !validRedditSubredditSegment(sub) {
		return "", "", false
	}
	switch suffix {
	case "search.json", "hot.json", "new.json", "top.json", "rising.json", "search/", "hot/", "new/", "top/", "rising/":
		return sub, suffix, true
	default:
		return "", "", false
	}
}

func redditCanonicalSubredditRedirectLocation(req *http.Request, location string) (string, string, bool) {
	if location == "" || strings.ContainsAny(location, "\r\n\x00") {
		return "", "", false
	}
	loc, err := url.Parse(location)
	if err != nil {
		return "", "", false
	}
	resolved := req.URL.ResolveReference(loc)
	if resolved.Scheme != "https" || resolved.Host != "www.reddit.com" || resolved.User != nil || resolved.Fragment != "" {
		return "", "", false
	}
	if resolved.RawQuery != req.URL.RawQuery || resolved.ForceQuery != req.URL.ForceQuery {
		return "", "", false
	}
	gotSub, gotSuffix, ok1 := redditSubredditPath(resolved.EscapedPath())
	wantSub, wantSuffix, ok2 := redditSubredditPath(req.URL.EscapedPath())
	if !ok1 || !ok2 || gotSuffix != wantSuffix || gotSub == wantSub || !asciiEqualFold(gotSub, wantSub) {
		return "", "", false
	}
	target := resolved.RequestURI()
	if _, ok := redditTargetRequest("www.reddit.com", target); !ok {
		return "", "", false
	}
	return target, gotSub, true
}

func redditSameTargetCaseFoldedSubreddit(got, want, canonicalSub string) bool {
	gotPath, gotQuery, gotHasQ := strings.Cut(got, "?")
	wantPath, wantQuery, wantHasQ := strings.Cut(want, "?")
	if gotHasQ != wantHasQ || gotQuery != wantQuery {
		return false
	}
	gotSub, gotSuffix, ok1 := redditSubredditPath(gotPath)
	wantSub, wantSuffix, ok2 := redditSubredditPath(wantPath)
	return ok1 && ok2 && gotSuffix == wantSuffix && gotSub == canonicalSub && gotSub != wantSub && asciiEqualFold(gotSub, wantSub)
}

func redditSameMorePostsCaseFoldedName(got, want, canonicalSub string) bool {
	gotPath, gotQuery, gotHasQ := strings.Cut(got, "?")
	wantPath, wantQuery, wantHasQ := strings.Cut(want, "?")
	if !gotHasQ || !wantHasQ || gotPath != wantPath || !strings.HasPrefix(gotPath, "/svc/shreddit/community-more-posts/") {
		return false
	}
	gotPairs := strings.Split(gotQuery, "&")
	wantPairs := strings.Split(wantQuery, "&")
	if len(gotPairs) != len(wantPairs) {
		return false
	}
	matchedName := false
	for i := range gotPairs {
		if gotPairs[i] == wantPairs[i] {
			continue
		}
		gotName, gotOK := strings.CutPrefix(gotPairs[i], "name=")
		wantName, wantOK := strings.CutPrefix(wantPairs[i], "name=")
		if !gotOK || !wantOK || matchedName || gotName != canonicalSub || gotName == wantName || !asciiEqualFold(gotName, wantName) || !validRedditSubredditSegment(gotName) {
			return false
		}
		matchedName = true
	}
	return matchedName
}

func redditCanonicalSubredditMatch(spec redditSpec, cursor string, html bool, canonicalSub string, req *http.Request) bool {
	if !redditSupportsCanonicalSubredditRedirect(spec) || canonicalSub == "" || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "www.reddit.com" || req.URL.User != nil {
		return false
	}
	if !html {
		target := req.URL.RequestURI()
		if spec.CursorFrom != nil {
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
			target = u.RequestURI()
		}
		return redditSameTargetCaseFoldedSubreddit(target, spec.Target, canonicalSub)
	}
	if spec.CursorFrom != nil && cursor == "" {
		return false
	}
	got := req.URL.RequestURI()
	for _, alt := range redditHTMLAlternatives(spec.Target, cursor) {
		if redditSameTargetCaseFoldedSubreddit(got, alt, canonicalSub) || redditSameMorePostsCaseFoldedName(got, alt, canonicalSub) {
			return true
		}
	}
	return false
}
