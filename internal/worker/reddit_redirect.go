package worker

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
)

func redditRedirectStatus(status int) bool {
	return status == http.StatusMovedPermanently ||
		status == http.StatusFound ||
		status == http.StatusTemporaryRedirect ||
		status == http.StatusPermanentRedirect
}

func redditSubredditSegment(path string) (string, string, bool) {
	rest, ok := strings.CutPrefix(path, "/r/")
	if !ok {
		return "", "", false
	}
	sub, tail, ok := strings.Cut(rest, "/")
	if !ok || !redditPathSegment(sub) {
		return "", "", false
	}
	return sub, tail, true
}

func redditSubredditOfRequest(req *http.Request) string {
	if sub, _, ok := redditSubredditSegment(req.URL.EscapedPath()); ok {
		return sub
	}
	if strings.HasPrefix(req.URL.EscapedPath(), "/svc/shreddit/community-more-posts/") {
		return req.URL.Query().Get("name")
	}
	return ""
}

func redditSameSubredditCaseOnly(got, want string) bool {
	if got == want || len(got) != len(want) || !redditPathSegment(got) || !redditPathSegment(want) {
		return false
	}
	for i := 0; i < len(want); i++ {
		if want[i] == '%' {
			if i+2 >= len(want) || got[i:i+3] != want[i:i+3] {
				return false
			}
			i += 2
			continue
		}
		g, w := got[i], want[i]
		if g >= 'A' && g <= 'Z' {
			g += 'a' - 'A'
		}
		if w >= 'A' && w <= 'Z' {
			w += 'a' - 'A'
		}
		if g != w {
			return false
		}
	}
	return true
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

func redditMorePostsQueryCaseOnly(wantQuery, gotQuery, sourceSub string) (string, bool) {
	wantPairs := strings.Split(wantQuery, "&")
	gotPairs := strings.Split(gotQuery, "&")
	if wantQuery == "" || gotQuery == "" || len(wantPairs) != len(gotPairs) {
		return "", false
	}
	canonical := ""
	for i := range wantPairs {
		if wantPairs[i] == gotPairs[i] {
			continue
		}
		wantName, wantOK := strings.CutPrefix(wantPairs[i], "name=")
		gotName, gotOK := strings.CutPrefix(gotPairs[i], "name=")
		if !wantOK || !gotOK || canonical != "" {
			return "", false
		}
		wantSub, err1 := url.QueryUnescape(wantName)
		gotSub, err2 := url.QueryUnescape(gotName)
		if err1 != nil || err2 != nil || gotSub == sourceSub || !redditSameSubredditCaseOnly(gotSub, wantSub) {
			return "", false
		}
		canonical = gotSub
	}
	return canonical, canonical != ""
}

func redditMorePostsSourceMatches(wantQuery, sourceQuery string) bool {
	if wantQuery == sourceQuery {
		return true
	}
	_, ok := redditMorePostsQueryCaseOnly(wantQuery, sourceQuery, "")
	return ok
}

func redditReplaceSubredditInTarget(target, canonical string) (string, bool) {
	path, raw, hasQuery := strings.Cut(target, "?")
	_, tail, ok := redditSubredditSegment(path)
	if !ok {
		return "", false
	}
	out := "/r/" + canonical + "/" + tail
	if hasQuery {
		out += "?" + raw
	}
	return out, true
}

func redditReplaceMorePostsName(target, canonical string) (string, bool) {
	path, raw, hasQuery := strings.Cut(target, "?")
	if !hasQuery || !strings.HasPrefix(path, "/svc/shreddit/community-more-posts/") {
		return "", false
	}
	pairs := strings.Split(raw, "&")
	replaced := false
	for i, pair := range pairs {
		if _, ok := strings.CutPrefix(pair, "name="); ok {
			pairs[i] = "name=" + url.QueryEscape(canonical)
			replaced = true
		}
	}
	if !replaced {
		return "", false
	}
	return path + "?" + strings.Join(pairs, "&"), true
}

func redditCanonicalSubredditMatch(spec redditSpec, cursor, sourceQuery, sourceSub string, htmlPhase bool, req *http.Request) (string, bool) {
	if !redditSupportsCanonicalSubredditRedirect(spec) || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "www.reddit.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.ForceQuery {
		return "", false
	}
	if !htmlPhase {
		if req.URL.RawQuery != sourceQuery {
			return "", false
		}
		specReq, ok := redditTargetRequest("www.reddit.com", spec.Target)
		if !ok {
			return "", false
		}
		wantSub, wantTail, ok := redditSubredditSegment(specReq.URL.EscapedPath())
		if !ok {
			return "", false
		}
		gotSub, gotTail, ok := redditSubredditSegment(req.URL.EscapedPath())
		if !ok || gotTail != wantTail || gotSub == sourceSub || !redditSameSubredditCaseOnly(gotSub, wantSub) {
			return "", false
		}
		return gotSub, true
	}
	gotPath := req.URL.EscapedPath()
	for _, alt := range redditHTMLAlternatives(spec.Target, cursor) {
		altReq, ok := redditTargetRequest("www.reddit.com", alt)
		if !ok {
			continue
		}
		altPath := altReq.URL.EscapedPath()
		if wantSub, wantTail, ok := redditSubredditSegment(altPath); ok {
			gotSub, gotTail, ok := redditSubredditSegment(gotPath)
			if ok && gotTail == wantTail && gotSub != sourceSub && redditSameSubredditCaseOnly(gotSub, wantSub) && req.URL.RawQuery == sourceQuery && req.URL.RawQuery == altReq.URL.RawQuery {
				return gotSub, true
			}
		}
		if gotPath == altPath && strings.HasPrefix(altPath, "/svc/shreddit/community-more-posts/") && redditMorePostsSourceMatches(altReq.URL.RawQuery, sourceQuery) {
			if canonical, ok := redditMorePostsQueryCaseOnly(altReq.URL.RawQuery, req.URL.RawQuery, sourceSub); ok {
				return canonical, true
			}
		}
	}
	return "", false
}

func redditJSONMatch(spec redditSpec, cursor, canonical string, req *http.Request) bool {
	if req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != spec.Host || req.URL.User != nil {
		return false
	}
	gotURI := req.URL.RequestURI()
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
		gotURI = u.RequestURI()
	}
	if gotURI == spec.Target {
		return true
	}
	if canonical != "" && redditSupportsCanonicalSubredditRedirect(spec) {
		alt, ok := redditReplaceSubredditInTarget(spec.Target, canonical)
		return ok && gotURI == alt
	}
	return false
}

func redditHTMLAlternatives(target, cursor string) []string {
	req, ok := redditTargetRequest("www.reddit.com", target)
	if !ok {
		return nil
	}
	effectiveCursor := cursor
	if effectiveCursor == "" {
		effectiveCursor = req.URL.Query().Get("after")
	}
	path := req.URL.EscapedPath()
	if path == "/search.json" || strings.HasPrefix(path, "/r/") && strings.HasSuffix(path, "/search.json") {
		q := req.URL.Query()
		q.Del("after")
		q.Del("count")
		q.Del("limit")
		q.Del("raw_json")
		if effectiveCursor != "" {
			q.Set("cursor", effectiveCursor)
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
			if effectiveCursor == "" {
				return []string{"/r/" + parts[2] + "/" + sort + "/"}
			}
			subreddit, err := url.PathUnescape(parts[2])
			if err != nil {
				return nil
			}
			q := url.Values{
				"after":      {base64.StdEncoding.EncodeToString([]byte(effectiveCursor))},
				"feedLength": {"0"},
				"name":       {subreddit},
				"t":          {"DAY"},
			}
			return []string{"/svc/shreddit/community-more-posts/" + sort + "/?" + q.Encode()}
		}
	}
	if path == "/api/info" && effectiveCursor == "" {
		id := req.URL.Query().Get("id")
		if strings.HasPrefix(id, "t3_") {
			return []string{"/comments/" + strings.TrimPrefix(id, "t3_") + "/"}
		}
	}
	if strings.HasPrefix(path, "/comments/") && strings.HasSuffix(path, ".json") && !strings.Contains(path, "/_/") && effectiveCursor == "" {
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

func redditHTMLMatch(spec redditSpec, cursor, canonical string, req *http.Request) bool {
	if spec.Host != "www.reddit.com" || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "www.reddit.com" || req.URL.User != nil {
		return false
	}
	if spec.CursorFrom != nil && cursor == "" {
		return false
	}
	got := req.URL.RequestURI()
	for _, alt := range redditHTMLAlternatives(spec.Target, cursor) {
		if got == alt {
			return true
		}
		if canonical != "" && redditSupportsCanonicalSubredditRedirect(spec) {
			if subAlt, ok := redditReplaceSubredditInTarget(alt, canonical); ok && got == subAlt {
				return true
			}
			if moreAlt, ok := redditReplaceMorePostsName(alt, canonical); ok && got == moreAlt {
				return true
			}
		}
	}
	return false
}
