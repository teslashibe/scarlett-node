package worker

import (
	"net/http"
	"net/url"
	"strings"
)

func validRedditSubredditName(name string) bool {
	if len(name) < 3 || len(name) > 21 {
		return false
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		if ch != '_' && !(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') && !(ch >= '0' && ch <= '9') {
			return false
		}
	}
	return true
}

func redditEqualASCIICaseOnly(got, want string) bool {
	return got != want &&
		validRedditSubredditName(got) &&
		validRedditSubredditName(want) &&
		strings.EqualFold(got, want)
}

func redditIsRedirectStatus(status int) bool {
	return status == http.StatusMovedPermanently ||
		status == http.StatusFound ||
		status == http.StatusTemporaryRedirect ||
		status == http.StatusPermanentRedirect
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

func redditSupportsCanonicalSubredditRedirect(spec redditSpec) bool {
	if spec.Host != "www.reddit.com" {
		return false
	}
	return spec.Operation == "subreddit_listing" || spec.Operation == "subreddit_search"
}

func redditRewriteSubredditTarget(target, canonical string) (string, bool) {
	if canonical == "" || !validRedditSubredditName(canonical) {
		return "", false
	}
	path, raw, hasQuery := strings.Cut(target, "?")
	if strings.HasPrefix(path, "/svc/shreddit/community-more-posts/") {
		q, err := url.ParseQuery(raw)
		if err != nil {
			return "", false
		}
		names := q["name"]
		if len(names) != 1 || !redditEqualASCIICaseOnly(canonical, names[0]) {
			return "", false
		}
		q.Set("name", canonical)
		return path + "?" + q.Encode(), true
	}
	parts := strings.Split(path, "/")
	if len(parts) >= 4 && parts[1] == "r" && redditEqualASCIICaseOnly(canonical, parts[2]) {
		parts[2] = canonical
		rewritten := strings.Join(parts, "/")
		if hasQuery {
			return rewritten + "?" + raw, true
		}
		return rewritten, true
	}
	return "", false
}

func redditSameTargetCaseOnlySubreddit(got, want string) (string, bool) {
	gotPath, gotRaw, gotHasQuery := strings.Cut(got, "?")
	wantPath, wantRaw, wantHasQuery := strings.Cut(want, "?")
	if gotHasQuery != wantHasQuery {
		return "", false
	}
	if strings.HasPrefix(wantPath, "/svc/shreddit/community-more-posts/") {
		if gotPath != wantPath || !gotHasQuery {
			return "", false
		}
		gotQ, gotErr := url.ParseQuery(gotRaw)
		wantQ, wantErr := url.ParseQuery(wantRaw)
		if gotErr != nil || wantErr != nil {
			return "", false
		}
		gotNames := gotQ["name"]
		wantNames := wantQ["name"]
		if len(gotNames) != 1 || len(wantNames) != 1 || !redditEqualASCIICaseOnly(gotNames[0], wantNames[0]) {
			return "", false
		}
		wantQ.Set("name", gotNames[0])
		if gotPath+"?"+wantQ.Encode() != got {
			return "", false
		}
		return gotNames[0], true
	}
	if gotRaw != wantRaw {
		return "", false
	}
	gotParts := strings.Split(gotPath, "/")
	wantParts := strings.Split(wantPath, "/")
	if len(gotParts) != len(wantParts) || len(gotParts) < 4 || gotParts[1] != "r" || wantParts[1] != "r" {
		return "", false
	}
	for i := 3; i < len(gotParts); i++ {
		if gotParts[i] != wantParts[i] {
			return "", false
		}
	}
	if !redditEqualASCIICaseOnly(gotParts[2], wantParts[2]) {
		return "", false
	}
	return gotParts[2], true
}

func redditTargetSubreddit(target string) string {
	path, raw, _ := strings.Cut(target, "?")
	if strings.HasPrefix(path, "/svc/shreddit/community-more-posts/") {
		q, err := url.ParseQuery(raw)
		if err != nil || len(q["name"]) != 1 {
			return ""
		}
		return q.Get("name")
	}
	parts := strings.Split(path, "/")
	if len(parts) >= 4 && parts[1] == "r" {
		return parts[2]
	}
	return ""
}

func redditCanonicalSubredditMatch(spec redditSpec, cursor string, htmlPhase bool, req *http.Request) (string, bool) {
	if !redditSupportsCanonicalSubredditRedirect(spec) ||
		req.Method != http.MethodGet ||
		req.URL.Scheme != "https" ||
		req.URL.Host != "www.reddit.com" ||
		req.URL.User != nil {
		return "", false
	}
	got := req.URL.RequestURI()
	if htmlPhase {
		for _, alt := range redditHTMLAlternatives(spec.Target, cursor) {
			if canonical, ok := redditSameTargetCaseOnlySubreddit(got, alt); ok {
				return canonical, true
			}
		}
		return "", false
	}
	want := spec.Target
	if spec.CursorFrom != nil {
		if cursor == "" {
			return "", false
		}
		u, err := url.Parse(want)
		if err != nil {
			return "", false
		}
		q := u.Query()
		q.Set("after", cursor)
		want = u.EscapedPath() + "?" + q.Encode()
	}
	return redditSameTargetCaseOnlySubreddit(got, want)
}

func redditRedirectLocationRequest(base *http.Request, resp *http.Response) (*http.Request, bool) {
	loc := resp.Header.Get("Location")
	if loc == "" {
		return nil, false
	}
	parsed, err := url.Parse(loc)
	if err != nil {
		return nil, false
	}
	resolved := base.URL.ResolveReference(parsed)
	if resolved.Scheme != "https" || resolved.Host != "www.reddit.com" || resolved.User != nil {
		return nil, false
	}
	return &http.Request{Method: http.MethodGet, URL: resolved}, true
}
