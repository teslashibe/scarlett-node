package reddit

import (
	"context"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	publicCommentRe         = regexp.MustCompile(`<shreddit-comment(?:\s[^>]*)?>`)
	publicHTMLDivRe         = regexp.MustCompile(`<div\b[^>]*>`)
	publicHTMLDivTokenRe    = regexp.MustCompile(`</?div\b[^>]*>`)
	publicHTMLAnchorWholeRe = regexp.MustCompile(`(?s)<a\b[^>]*>.*?</a>`)
	publicHTMLImageRe       = regexp.MustCompile(`<(?:img|faceplate-img)\b[^>]*>`)
	publicHTMLBlockRe       = regexp.MustCompile(`(?i)</?(?:p|div|br|li|ul|ol|blockquote|pre|h[1-6]|tr|table|section|details|summary)\b[^>]*>`)
	publicHTMLTagRe         = regexp.MustCompile(`<[^>]+>`)
	publicHTMLCommentTagRe  = regexp.MustCompile(`(?s)<!--.*?-->`)
	publicHTMLScriptStyleRe = regexp.MustCompile(`(?is)<(?:script|style)\b[^>]*>.*?</(?:script|style)>`)
	publicHTMLNewlineRunRe  = regexp.MustCompile(`\n[ \t]*\n(?:[ \t]*\n)+`)
)

func publicPostFromTag(tag string) (Post, bool) {
	attrs := publicHTMLAttributes(tag)
	id, fullname, ok := publicPostIdentity(attrs["id"])
	if !ok {
		return Post{}, false
	}
	return Post{
		ID:            id,
		Fullname:      fullname,
		Subreddit:     attrs["subreddit-name"],
		Title:         attrs["post-title"],
		Author:        attrs["author"],
		URL:           attrs["content-href"],
		Permalink:     attrs["permalink"],
		Domain:        attrs["domain"],
		Score:         publicHTMLInt(attrs["score"]),
		UpvoteRatio:   publicHTMLFloat(attrs["upvote-ratio"]),
		NumComments:   publicHTMLInt(attrs["comment-count"]),
		TotalAwards:   publicHTMLInt(attrs["award-count"]),
		Created:       publicHTMLTime(attrs["created-timestamp"]),
		IsSelf:        attrs["post-type"] == "text" || strings.HasPrefix(attrs["domain"], "self."),
		Over18:        publicHTMLBool(tag, attrs, "nsfw"),
		Stickied:      publicHTMLBool(tag, attrs, "stickied"),
		Locked:        publicHTMLBool(tag, attrs, "locked"),
		Archived:      publicHTMLBool(tag, attrs, "archived"),
		Saved:         publicHTMLBool(tag, attrs, "saved"),
		Hidden:        publicHTMLBool(tag, attrs, "hidden"),
		IsVideo:       attrs["post-type"] == "video",
		Distinguished: attrs["distinguished"],
		LinkFlairText: attrs["link-flair-text"],
	}, true
}

func publicPostFromHTML(body []byte, expectedID string) (*Post, error) {
	for _, tag := range publicShredditPostRe.FindAllString(string(body), -1) {
		post, ok := publicPostFromTag(tag)
		if !ok || post.ID != expectedID {
			continue
		}
		if text, ok := publicHTMLInnerByID(string(body), post.Fullname+"-post-rtjson-content"); ok {
			post.SelfText = publicHTMLText(text)
		}
		return &post, nil
	}
	return nil, nil
}

func (c *Client) postPublicHTMLContext(ctx context.Context, postID string) (*Post, error) {
	body, err := c.publicHTMLGet(ctx, "/comments/"+url.PathEscape(postID)+"/")
	if err != nil {
		return nil, err
	}
	return publicPostFromHTML(body, postID)
}

func (c *Client) postCommentsPublicHTMLContext(ctx context.Context, postID string, opts *PostCommentsOptions) (*Post, []Comment, error) {
	body, err := c.publicHTMLGet(ctx, publicCommentsHTMLPath(postID, opts))
	if err != nil {
		return nil, nil, err
	}
	post, err := publicPostFromHTML(body, postID)
	if err != nil {
		return nil, nil, err
	}
	if post == nil {
		return nil, nil, fmt.Errorf("post not found")
	}
	comments, more := publicCommentsFromHTML(body, *post)
	publicCommentDepths(comments, *post)
	if opts != nil && opts.Depth == 1 {
		return post, filterPublicComments(comments, *post, opts), nil
	}
	comments = filterPublicCommentLimit(comments, *post, opts)
	more = filterPublicMoreByComments(more, comments)
	seen := make(map[string]struct{}, len(comments))
	for _, comment := range comments {
		seen[comment.Fullname] = struct{}{}
	}
	visited := make(map[string]struct{})
	for requests := 0; len(more) > 0 && requests < moreRequestLimit(opts); {
		next := more[0]
		more = more[1:]
		u, err := url.Parse(next)
		if err != nil {
			continue
		}
		key := u.Path
		if _, ok := visited[key]; ok {
			continue
		}
		visited[key] = struct{}{}
		publicCommentsOptionsQuery(u, opts)
		requests++
		page, err := c.publicHTMLGet(ctx, u.String())
		if err != nil {
			return nil, nil, fmt.Errorf("expanding comments: %w", err)
		}
		newComments, newMore := publicCommentsFromHTML(page, *post)
		for _, comment := range newComments {
			if _, ok := seen[comment.Fullname]; ok {
				continue
			}
			seen[comment.Fullname] = struct{}{}
			comments = append(comments, comment)
		}
		more = append(more, newMore...)
	}
	publicCommentDepths(comments, *post)
	return post, filterPublicComments(comments, *post, opts), nil
}

func publicCommentsHTMLPath(postID string, opts *PostCommentsOptions) string {
	u := &url.URL{Path: "/comments/" + url.PathEscape(postID) + "/"}
	publicCommentsOptionsQuery(u, opts)
	return u.String()
}

func publicCommentsOptionsQuery(u *url.URL, opts *PostCommentsOptions) {
	q := u.Query()
	if opts != nil {
		if opts.Sort != "" {
			q.Set("sort", opts.Sort)
		}
		if opts.Limit > 0 {
			q.Set("limit", strconv.Itoa(opts.Limit))
		}
		if opts.Depth > 0 {
			q.Set("depth", strconv.Itoa(opts.Depth))
		}
	}
	u.RawQuery = q.Encode()
}

func publicCommentsFromHTML(body []byte, post Post) ([]Comment, []string) {
	src := string(body)
	locations := publicCommentRe.FindAllStringIndex(src, -1)
	comments := make([]Comment, 0, len(locations))
	seen := make(map[string]struct{}, len(locations))
	parents := make(map[string]Comment, len(locations))
	for i, location := range locations {
		tag := src[location[0]:location[1]]
		attrs := publicHTMLAttributes(tag)
		fullname := attrs["thingid"]
		if !nativeFullname.MatchString(fullname) || !strings.HasPrefix(fullname, "t1_") {
			continue
		}
		if postID := attrs["postid"]; postID != "" && postID != post.Fullname {
			continue
		}
		permalink := attrs["permalink"]
		if attrs["postid"] == "" && !strings.Contains(permalink, "/comments/"+post.ID+"/comment/") {
			continue
		}
		if _, ok := seen[fullname]; ok {
			continue
		}
		seen[fullname] = struct{}{}
		depth := publicHTMLInt(attrs["depth"])
		parent := attrs["parentid"]
		if parent == "" {
			parent = post.Fullname
			if depth > 0 {
				for j := i - 1; j >= 0; j-- {
					candidate := comments[j]
					if candidate.Depth == depth-1 {
						parent = candidate.Fullname
						break
					}
				}
			}
		}
		if known, ok := parents[parent]; ok {
			depth = known.Depth + 1
		}
		bodyHTML, _ := publicHTMLInnerByID(src, fullname+"-comment-rtjson-content")
		if bodyHTML == "" {
			bodyHTML, _ = publicHTMLInnerByID(src, fullname+"-post-rtjson-content")
		}
		distinguished := attrs["distinguished"]
		if distinguished == "" && publicHTMLBool(tag, attrs, "is-mod-distinguished") {
			distinguished = "moderator"
		}
		if distinguished == "" && publicHTMLBool(tag, attrs, "is-admin-distinguished") {
			distinguished = "admin"
		}
		var editedAt *time.Time
		if edited := attrs["edited-timestamp"]; edited != "" {
			parsed := publicHTMLTime(edited)
			editedAt = &parsed
		}
		comment := Comment{
			ID:            strings.TrimPrefix(fullname, "t1_"),
			Fullname:      fullname,
			Author:        attrs["author"],
			Body:          publicHTMLText(bodyHTML),
			BodyHTML:      bodyHTML,
			Subreddit:     post.Subreddit,
			Score:         publicHTMLInt(attrs["score"]),
			Created:       publicHTMLTime(attrs["created"]),
			ParentID:      parent,
			LinkID:        post.Fullname,
			LinkTitle:     post.Title,
			Permalink:     permalink,
			Depth:         depth,
			IsSubmitter:   attrs["author"] == post.Author,
			Stickied:      publicHTMLBool(tag, attrs, "stickied"),
			Edited:        publicHTMLBool(tag, attrs, "edited") || editedAt != nil,
			EditedAt:      editedAt,
			Distinguished: distinguished,
		}
		comments = append(comments, comment)
		parents[fullname] = comment
	}
	return comments, publicMoreCommentLinks(src, post.ID)
}

func publicMoreCommentLinks(src, postID string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, tag := range publicAnchorRe.FindAllString(src, -1) {
		attrs := publicHTMLAttributes(tag)
		if attrs["slot"] != "more-comments-permalink" {
			continue
		}
		href := attrs["href"]
		u, err := url.Parse(href)
		if err != nil || u.Host != "" && u.Host != "www.reddit.com" || !strings.Contains(u.Path, "/comments/"+postID+"/comment/") {
			continue
		}
		if _, ok := seen[u.Path]; ok {
			continue
		}
		seen[u.Path] = struct{}{}
		out = append(out, u.RequestURI())
	}
	return out
}

func publicCommentDepths(comments []Comment, post Post) {
	parents := make(map[string]int, len(comments))
	for i, comment := range comments {
		parents[comment.Fullname] = i
	}
	// Resolve each parent chain once. The previous repeated full-slice passes
	// were quadratic when Reddit returned a deep chain in reverse order.
	state := make([]uint8, len(comments))
	var resolveDepth func(int) (int, bool)
	resolveDepth = func(i int) (int, bool) {
		if state[i] == 2 {
			return comments[i].Depth, true
		}
		if state[i] == 1 {
			return 0, false
		}
		state[i] = 1
		defer func() { state[i] = 2 }()
		if comments[i].ParentID == post.Fullname {
			comments[i].Depth = 0
			return 0, true
		}
		parent, ok := parents[comments[i].ParentID]
		if !ok {
			return comments[i].Depth, true
		}
		depth, ok := resolveDepth(parent)
		if !ok {
			return comments[i].Depth, false
		}
		comments[i].Depth = depth + 1
		return comments[i].Depth, true
	}
	for i := range comments {
		resolveDepth(i)
	}
}

func filterPublicComments(comments []Comment, post Post, opts *PostCommentsOptions) []Comment {
	comments = filterPublicCommentLimit(comments, post, opts)
	return filterPublicCommentDepth(comments, opts)
}

func filterPublicCommentLimit(comments []Comment, post Post, opts *PostCommentsOptions) []Comment {
	if opts == nil || opts.Limit <= 0 {
		return comments
	}
	parents := make(map[string]Comment, len(comments))
	for _, comment := range comments {
		parents[comment.Fullname] = comment
	}
	rootAllowed := make(map[string]bool)
	roots := 0
	for _, comment := range comments {
		if comment.ParentID != post.Fullname {
			continue
		}
		roots++
		rootAllowed[comment.Fullname] = roots <= opts.Limit
	}
	out := make([]Comment, 0, len(comments))
	for _, comment := range comments {
		root := comment.Fullname
		visited := make(map[string]struct{})
		for root != post.Fullname {
			if _, ok := visited[root]; ok {
				break
			}
			visited[root] = struct{}{}
			parent, ok := parents[root]
			if !ok {
				break
			}
			if parent.ParentID == post.Fullname {
				root = parent.Fullname
				break
			}
			root = parent.ParentID
		}
		if allowed, ok := rootAllowed[root]; ok && !allowed {
			continue
		}
		out = append(out, comment)
	}
	return out
}

func filterPublicMoreByComments(more []string, comments []Comment) []string {
	kept := make(map[string]struct{}, len(comments))
	for _, comment := range comments {
		kept[comment.Fullname] = struct{}{}
	}
	out := make([]string, 0, len(more))
	for _, href := range more {
		u, err := url.Parse(href)
		if err != nil {
			continue
		}
		marker := strings.LastIndex(u.Path, "/comment/")
		if marker < 0 {
			continue
		}
		id := strings.Trim(u.Path[marker+len("/comment/"):], "/")
		if _, ok := kept["t1_"+id]; !ok {
			continue
		}
		out = append(out, href)
	}
	return out
}

func filterPublicCommentDepth(comments []Comment, opts *PostCommentsOptions) []Comment {
	if opts == nil || opts.Depth <= 0 {
		return comments
	}
	out := make([]Comment, 0, len(comments))
	for _, comment := range comments {
		if comment.Depth < opts.Depth {
			out = append(out, comment)
		}
	}
	return out
}

func publicHTMLInnerByID(src, id string) (string, bool) {
	for _, location := range publicHTMLDivRe.FindAllStringIndex(src, -1) {
		attrs := publicHTMLAttributes(src[location[0]:location[1]])
		if attrs["id"] != id {
			continue
		}
		depth := 1
		for _, token := range publicHTMLDivTokenRe.FindAllStringIndex(src[location[1]:], -1) {
			if src[location[1]+token[0]:location[1]+token[0]+2] == "</" {
				depth--
				if depth == 0 {
					return src[location[1] : location[1]+token[0]], true
				}
			} else {
				depth++
			}
		}
		return "", false
	}
	return "", false
}

func publicHTMLText(src string) string {
	if src == "" {
		return ""
	}
	src = publicHTMLScriptStyleRe.ReplaceAllString(src, "")
	src = publicHTMLCommentTagRe.ReplaceAllString(src, "")
	src = publicHTMLAnchorWholeRe.ReplaceAllStringFunc(src, func(segment string) string {
		openingEnd := strings.Index(segment, ">")
		if openingEnd < 0 {
			return ""
		}
		attrs := publicHTMLAttributes(segment[:openingEnd+1])
		inner := segment[openingEnd+1 : len(segment)-len("</a>")]
		text := publicHTMLInlineText(inner)
		href := attrs["href"]
		if text == "" || href == "" || text == href {
			return text
		}
		return "[" + text + "](" + href + ")"
	})
	src = publicHTMLImageRe.ReplaceAllStringFunc(src, func(tag string) string {
		return publicHTMLAttributes(tag)["alt"]
	})
	src = publicHTMLBlockRe.ReplaceAllString(src, "\n")
	src = publicHTMLTagRe.ReplaceAllString(src, "")
	return publicNormalizeHTMLText(html.UnescapeString(src))
}

func publicHTMLInlineText(src string) string {
	src = publicHTMLTagRe.ReplaceAllString(src, "")
	return strings.Join(strings.Fields(html.UnescapeString(src)), " ")
}

func publicNormalizeHTMLText(src string) string {
	src = strings.ReplaceAll(src, "\r\n", "\n")
	src = strings.ReplaceAll(src, "\r", "\n")
	lines := strings.Split(src, "\n")
	for i, line := range lines {
		lines[i] = strings.Join(strings.Fields(line), " ")
	}
	src = strings.Join(lines, "\n")
	src = publicHTMLNewlineRunRe.ReplaceAllString(src, "\n\n")
	return strings.TrimSpace(src)
}
