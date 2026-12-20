package reddit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxPublicHTMLSize = 32 << 20

var (
	publicShredditPostRe = regexp.MustCompile(`<shreddit-post\b[^>]*>`)
	publicSearchPostRe   = regexp.MustCompile(`<search-telemetry-tracker\b[^>]*\bdata-testid="search-sdui-post"[^>]*>`)
	publicPartialRe      = regexp.MustCompile(`<faceplate-partial\b[^>]*>`)
	publicAnchorRe       = regexp.MustCompile(`<a\b[^>]*>`)
	publicTimeAgoRe      = regexp.MustCompile(`<faceplate-timeago\b[^>]*>`)
	publicNumberRe       = regexp.MustCompile(`<faceplate-number\b[^>]*>`)
	publicAttributeRe    = regexp.MustCompile(`([A-Za-z_:][A-Za-z0-9_:.-]*)="([^"]*)"`)
	publicVotesRe        = regexp.MustCompile(`</faceplate-number>\s*votes`)
	publicCommentsRe     = regexp.MustCompile(`</faceplate-number>\s*comments`)
)

func (c *Client) searchPublicHTMLContext(ctx context.Context, jsonPath string) (*PostListing, error) {
	htmlPath, err := publicSearchPath(jsonPath)
	if err != nil {
		return nil, err
	}
	page, err := c.publicHTMLGet(ctx, htmlPath)
	if err != nil {
		return nil, err
	}
	return parsePublicSearchHTML(page)
}

func (c *Client) listingPublicHTMLContext(ctx context.Context, subreddit, sort, after string) (*PostListing, error) {
	if !nativeName.MatchString(subreddit) {
		return nil, fmt.Errorf("invalid subreddit %q", subreddit)
	}
	switch sort {
	case "hot", "new", "top", "rising":
	default:
		return nil, fmt.Errorf("invalid subreddit sort %q", sort)
	}

	var htmlPath string
	if after == "" {
		htmlPath = "/r/" + url.PathEscape(subreddit) + "/" + sort + "/"
	} else {
		q := url.Values{
			"after":      {base64.StdEncoding.EncodeToString([]byte(after))},
			"t":          {"DAY"},
			"name":       {subreddit},
			"feedLength": {"0"},
		}
		htmlPath = "/svc/shreddit/community-more-posts/" + sort + "/?" + q.Encode()
	}
	page, err := c.publicHTMLGet(ctx, htmlPath)
	if err != nil {
		return nil, err
	}
	return parsePublicListingHTML(page)
}

func (c *Client) publicHTMLGet(ctx context.Context, path string) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < oauthGetAttempts; attempt++ {
		body, retry, err := c.publicHTMLGetAttempt(ctx, path)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if !retry || attempt == oauthGetAttempts-1 {
			return nil, err
		}
		if err := waitForReadRetry(ctx, attempt); err != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

func (c *Client) publicHTMLGetAttempt(ctx context.Context, path string) ([]byte, bool, error) {
	resp, err := c.doRequestAcceptClient(ctx, http.MethodGet, wwwBaseURL+path, nil, "", "text/vnd.reddit.partial+html, text/html,application/xhtml+xml", c.publicHTMLClient)
	if err != nil {
		return nil, transientReadError(err), err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPublicHTMLSize+1))
	if err != nil {
		err = fmt.Errorf("reading public HTML response from %s: %w", path, err)
		return nil, transientReadError(err), err
	}
	if len(body) > maxPublicHTMLSize {
		return nil, false, fmt.Errorf("public HTML response from %s exceeds %d bytes", path, maxPublicHTMLSize)
	}
	if resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("unexpected status %d from %s: %s", resp.StatusCode, path, truncate(string(body), 200))
		return nil, retryableReadStatus(resp.StatusCode), err
	}
	if strings.Contains(string(body), "<title>Reddit - Prove your humanity</title>") || strings.Contains(string(body), "js_challenge") {
		return nil, false, fmt.Errorf("public HTML response from %s is a Reddit challenge", path)
	}
	return body, false, nil
}

func isForbiddenReadError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unexpected status 403 from ")
}

func publicSearchPath(jsonPath string) (string, error) {
	u, err := url.Parse(jsonPath)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if after := q.Get("after"); after != "" {
		q.Set("cursor", after)
	}
	q.Del("after")
	q.Del("count")
	q.Del("limit")
	q.Del("raw_json")
	q.Set("type", "posts")
	path := strings.TrimSuffix(u.Path, ".json") + "/"
	return path + "?" + q.Encode(), nil
}

func parsePublicListingHTML(body []byte) (*PostListing, error) {
	src := string(body)
	result := &PostListing{After: publicListingCursor(src)}
	for _, tag := range publicShredditPostRe.FindAllString(src, -1) {
		if post, ok := publicPostFromTag(tag); ok {
			result.Posts = append(result.Posts, post)
		}
	}
	return result, nil
}

type publicSearchTracking struct {
	Post struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		NSFW  bool   `json:"nsfw"`
	} `json:"post"`
	Profile struct {
		Name string `json:"name"`
	} `json:"profile"`
	Subreddit struct {
		Name string `json:"name"`
	} `json:"subreddit"`
}

func parsePublicSearchHTML(body []byte) (*PostListing, error) {
	src := string(body)
	result := &PostListing{After: publicSearchCursor(src)}
	locations := publicSearchPostRe.FindAllStringIndex(src, -1)
	for i, location := range locations {
		end := len(src)
		if i+1 < len(locations) {
			end = locations[i+1][0]
		}
		chunk := src[location[0]:end]
		attrs := publicHTMLAttributes(src[location[0]:location[1]])
		var tracking publicSearchTracking
		if json.Unmarshal([]byte(attrs["data-faceplate-tracking-context"]), &tracking) != nil {
			continue
		}
		id, fullname, ok := publicPostIdentity(tracking.Post.ID)
		if !ok {
			continue
		}
		permalink := publicSearchPermalink(chunk)
		post := Post{
			ID:          id,
			Fullname:    fullname,
			Subreddit:   tracking.Subreddit.Name,
			Title:       tracking.Post.Title,
			Author:      tracking.Profile.Name,
			URL:         permalink,
			Permalink:   permalink,
			Score:       publicSearchMetric(chunk, publicVotesRe),
			NumComments: publicSearchMetric(chunk, publicCommentsRe),
			Created:     publicSearchCreated(chunk),
			Over18:      tracking.Post.NSFW,
		}
		result.Posts = append(result.Posts, post)
	}
	return result, nil
}

func publicHTMLAttributes(tag string) map[string]string {
	attrs := make(map[string]string)
	for _, match := range publicAttributeRe.FindAllStringSubmatch(tag, -1) {
		attrs[strings.ToLower(match[1])] = html.UnescapeString(match[2])
	}
	return attrs
}

func publicPostIdentity(fullname string) (string, string, bool) {
	if !nativeFullname.MatchString(fullname) || !strings.HasPrefix(fullname, "t3_") {
		return "", "", false
	}
	return strings.TrimPrefix(fullname, "t3_"), fullname, true
}

func publicHTMLInt(value string) int {
	n, _ := strconv.Atoi(value)
	return n
}

func publicHTMLFloat(value string) float64 {
	n, _ := strconv.ParseFloat(value, 64)
	return n
}

func publicHTMLBool(tag string, attrs map[string]string, name string) bool {
	if _, ok := attrs[name]; ok {
		return true
	}
	pattern := regexp.MustCompile(`(?:^|\s)` + regexp.QuoteMeta(name) + `(?:\s|/?>)`)
	return pattern.MatchString(tag)
}

func publicHTMLTime(value string) time.Time {
	for _, layout := range []string{"2006-01-02T15:04:05.999999999-0700", time.RFC3339Nano} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed
		}
	}
	return time.Time{}
}

func publicSearchPermalink(chunk string) string {
	for _, tag := range publicAnchorRe.FindAllString(chunk, -1) {
		attrs := publicHTMLAttributes(tag)
		if attrs["data-testid"] == "post-title" || attrs["data-testid"] == "post-title-text" {
			return attrs["href"]
		}
	}
	return ""
}

func publicSearchCreated(chunk string) time.Time {
	if tag := publicTimeAgoRe.FindString(chunk); tag != "" {
		return publicHTMLTime(publicHTMLAttributes(tag)["ts"])
	}
	return time.Time{}
}

func publicSearchMetric(chunk string, metric *regexp.Regexp) int {
	for _, location := range publicNumberRe.FindAllStringIndex(chunk, -1) {
		tail := chunk[location[1]:]
		closing := strings.Index(tail, "</faceplate-number>")
		if closing < 0 {
			continue
		}
		end := closing + len("</faceplate-number>") + 32
		if end > len(tail) {
			end = len(tail)
		}
		if !metric.MatchString(tail[:end]) {
			continue
		}
		return publicHTMLInt(publicHTMLAttributes(chunk[location[0]:location[1]])["number"])
	}
	return 0
}

func publicSearchCursor(src string) string {
	for _, tag := range publicPartialRe.FindAllString(src, -1) {
		srcAttr := publicHTMLAttributes(tag)["src"]
		u, err := url.Parse(srcAttr)
		if err != nil || !strings.Contains(u.Path, "/search") {
			continue
		}
		if cursor := u.Query().Get("cursor"); cursor != "" {
			return cursor
		}
	}
	return ""
}

func publicListingCursor(src string) string {
	for _, tag := range publicPartialRe.FindAllString(src, -1) {
		srcAttr := publicHTMLAttributes(tag)["src"]
		u, err := url.Parse(srcAttr)
		if err != nil || !strings.Contains(u.Path, "/svc/shreddit/community-more-posts/") {
			continue
		}
		after := u.Query().Get("after")
		if after == "" {
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(after)
		if err == nil && nativeFullname.MatchString(string(decoded)) && strings.HasPrefix(string(decoded), "t3_") {
			return string(decoded)
		}
		return after
	}
	return ""
}
