package reddit

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
)

// Submit creates a new self-post in the given subreddit.
func (c *Client) Submit(subreddit, title, body string) (*Post, error) {
	form := url.Values{
		"api_type": {"json"},
		"kind":     {"self"},
		"sr":       {subreddit},
		"title":    {title},
		"text":     {body},
	}
	resp, err := c.oauthPost("/api/submit", form)
	if err != nil {
		return nil, fmt.Errorf("submitting post: %w", err)
	}
	return parseSubmitResponse(resp)
}

// SubmitLink creates a new link post in the given subreddit.
func (c *Client) SubmitLink(subreddit, title, linkURL string) (*Post, error) {
	form := url.Values{
		"api_type": {"json"},
		"kind":     {"link"},
		"sr":       {subreddit},
		"title":    {title},
		"url":      {linkURL},
	}
	resp, err := c.oauthPost("/api/submit", form)
	if err != nil {
		return nil, fmt.Errorf("submitting link: %w", err)
	}
	return parseSubmitResponse(resp)
}

func parseSubmitResponse(resp []byte) (*Post, error) {
	var result struct {
		JSON struct {
			Data struct {
				ID   string `json:"id"`
				Name string `json:"name"`
				URL  string `json:"url"`
			} `json:"data"`
		} `json:"json"`
	}
	if err := json.Unmarshal(resp, &result); err != nil {
		return nil, fmt.Errorf("parsing submit response: %w", err)
	}
	return &Post{
		ID:       result.JSON.Data.ID,
		Fullname: result.JSON.Data.Name,
		URL:      result.JSON.Data.URL,
	}, nil
}

// Reply posts a comment reply to the given parent (post or comment fullname).
// Returns the new comment's ID.
func (c *Client) Reply(parentID, body string) (string, error) {
	return c.ReplyContext(context.Background(), parentID, body)
}

// ReplyContext is Reply with an explicit cancellation/deadline boundary.
func (c *Client) ReplyContext(ctx context.Context, parentID, body string) (string, error) {
	form := url.Values{
		"api_type": {"json"},
		"thing_id": {parentID},
		"text":     {body},
	}
	resp, err := c.oauthPostContext(ctx, "/api/comment", form)
	if err != nil {
		return "", fmt.Errorf("posting comment: %w", err)
	}

	var result struct {
		JSON struct {
			// Errors carries Reddit's application-level error list (e.g.
			// QUOTA_FILLED, RATELIMIT). Each entry is a 3-element slice:
			// [code, message, field]. The HTTP status is still 200, so
			// checking here is the only way to surface these failures.
			Errors [][]string `json:"errors"`
			Data   struct {
				Things []struct {
					Data struct {
						ID string `json:"id"`
					} `json:"data"`
				} `json:"things"`
			} `json:"data"`
		} `json:"json"`
	}
	if err := json.Unmarshal(resp, &result); err != nil {
		return "", fmt.Errorf("parsing comment response: %w", err)
	}
	if len(result.JSON.Errors) > 0 {
		e := result.JSON.Errors[0]
		msg := "reddit error posting comment"
		if len(e) >= 2 {
			msg = fmt.Sprintf("reddit error: %s — %s", e[0], e[1])
		} else if len(e) == 1 {
			msg = fmt.Sprintf("reddit error: %s", e[0])
		}
		return "", fmt.Errorf("%s", msg)
	}
	if len(result.JSON.Data.Things) == 0 {
		return "", fmt.Errorf("no comment returned in response")
	}
	return result.JSON.Data.Things[0].Data.ID, nil
}

// Edit updates the text of a self-post or comment identified by its fullname.
func (c *Client) Edit(fullname, newText string) error {
	form := url.Values{
		"api_type": {"json"},
		"thing_id": {fullname},
		"text":     {newText},
	}
	_, err := c.oauthPost("/api/editusertext", form)
	if err != nil {
		return fmt.Errorf("editing %s: %w", fullname, err)
	}
	return nil
}

// Delete removes a post or comment identified by its fullname.
func (c *Client) Delete(fullname string) error {
	form := url.Values{
		"id": {fullname},
	}
	_, err := c.oauthPost("/api/del", form)
	if err != nil {
		return fmt.Errorf("deleting %s: %w", fullname, err)
	}
	return nil
}

// PostInfo fetches the live state of a single post by ID, returning the
// current Score, UpvoteRatio, NumComments, and (for posts the
// authenticated user authored) ViewCount. Use this to refresh metrics
// on a post that's already been published.
//
// id may be either the bare post ID (e.g. "abc123") or the fullname
// (e.g. "t3_abc123") — both are normalized.
//
// For looking up multiple posts at once, prefer PostsInfo (one HTTP
// call vs N).
func (c *Client) PostInfo(id string) (*Post, error) {
	return c.PostInfoContext(context.Background(), id)
}

// PostInfoContext fetches public post state with caller-owned cancellation.
func (c *Client) PostInfoContext(ctx context.Context, id string) (*Post, error) {
	posts, err := c.PostsInfoContext(ctx, []string{id})
	if err != nil {
		return nil, err
	}
	if len(posts) == 0 {
		return nil, fmt.Errorf("post %s not found (deleted, removed, or invalid id)", id)
	}
	return &posts[0], nil
}

// PostsInfo fetches the live state of multiple posts in a single
// /api/info request. Reddit caps each /api/info call at 100 IDs; this
// method automatically chunks larger requests and returns a flat slice
// in the order Reddit returned them (which roughly matches input order
// but isn't strictly guaranteed).
//
// IDs missing from the response (deleted/removed posts, malformed IDs)
// are silently dropped; callers can detect them by comparing input
// length to output length.
//
// Each input id may be either a bare ID ("abc123") or a fullname
// ("t3_abc123") — both are normalized to the t3_ form Reddit expects.
func (c *Client) PostsInfo(ids []string) ([]Post, error) {
	return c.PostsInfoContext(context.Background(), ids)
}

// PostsInfoContext fetches public post state with caller-owned cancellation.
func (c *Client) PostsInfoContext(ctx context.Context, ids []string) ([]Post, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	const maxPerRequest = 100
	out := make([]Post, 0, len(ids))
	for start := 0; start < len(ids); start += maxPerRequest {
		end := start + maxPerRequest
		if end > len(ids) {
			end = len(ids)
		}
		fullnames := make([]string, 0, end-start)
		for _, id := range ids[start:end] {
			fullnames = append(fullnames, normalizePostFullname(id))
		}
		path := "/api/info?id=" + url.QueryEscape(strings.Join(fullnames, ",")) + "&raw_json=1"
		body, err := c.publicGetContext(ctx, path)
		if err != nil {
			if c.publicFallback(err) {
				for _, fullname := range fullnames {
					post, htmlErr := c.postPublicHTMLContext(ctx, strings.TrimPrefix(fullname, "t3_"))
					if htmlErr != nil {
						return nil, fmt.Errorf("fetching post info: %w", htmlErr)
					}
					if post != nil {
						out = append(out, *post)
					}
				}
				continue
			}
			return nil, fmt.Errorf("fetching post info: %w", err)
		}
		_, children, err := parseListing(body)
		if err != nil {
			return nil, fmt.Errorf("parsing post info: %w", err)
		}
		for _, child := range children {
			if child.Kind != "t3" {
				continue
			}
			var rp rawPost
			if err := json.Unmarshal(child.Data, &rp); err != nil {
				return nil, fmt.Errorf("unmarshaling post: %w", err)
			}
			out = append(out, rp.toPost())
		}
	}
	return out, nil
}

// PostCommentsOptions tunes a PostComments call. Zero values are sane
// defaults.
type PostCommentsOptions struct {
	// Sort is one of "confidence" (default), "top", "new", "controversial",
	// "old", "qa". Maps to Reddit's `sort` query param.
	Sort string
	// Limit sets Reddit's initial comment-listing limit. Reddit's max is 500;
	// zero defers to its default (~200). "more" placeholders are still expanded.
	Limit int
	// Depth caps the comment-tree depth. Zero defers to Reddit's
	// default (full tree). Set to 1 if you only want top-level replies.
	Depth int
	// MaxMoreRequests bounds expansion requests after the initial comment page.
	// Zero uses 10, values above 200 use 200, and negative disables expansion.
	// Reaching the cap returns the comments read so far without an error.
	MaxMoreRequests int
}

// PostComments fetches the post and its comment tree by post ID. The
// returned Post has the same engagement fields as PostInfo would
// return, and the comment slice is depth-first ordered (parents before
// their children) so callers can rebuild a tree by following ParentID.
//
// id may be the bare post ID or the fullname; the t3_ prefix is stripped.
//
// Reddit's comment endpoint returns "more" placeholders for very deep or very
// wide trees. PostComments expands them through /api/morechildren and comment
// continuations, bounded by MaxMoreRequests. Reaching that cap returns the
// comments read so far without an error.
func (c *Client) PostComments(id string, opts *PostCommentsOptions) (*Post, []Comment, error) {
	return c.PostCommentsContext(context.Background(), id, opts)
}

// PostCommentsContext is PostComments with a caller-owned cancellation boundary.
func (c *Client) PostCommentsContext(ctx context.Context, id string, opts *PostCommentsOptions) (*Post, []Comment, error) {
	bareID := strings.TrimPrefix(normalizePostFullname(id), "t3_")
	if bareID == "" {
		return nil, nil, fmt.Errorf("empty post id")
	}
	if opts == nil {
		opts = &PostCommentsOptions{}
	}
	q := url.Values{}
	q.Set("raw_json", "1")
	if opts.Sort != "" {
		q.Set("sort", opts.Sort)
	}
	if opts.Limit > 0 {
		q.Set("limit", strconv.Itoa(opts.Limit))
	}
	if opts.Depth > 0 {
		q.Set("depth", strconv.Itoa(opts.Depth))
	}
	path := "/comments/" + bareID + ".json?" + q.Encode()
	body, err := c.publicGetContext(ctx, path)
	if err != nil {
		if c.publicFallback(err) {
			return c.postCommentsPublicHTMLContext(ctx, bareID, opts)
		}
		return nil, nil, fmt.Errorf("fetching comments: %w", err)
	}
	// /comments returns a 2-element JSON array: [postListing, commentListing].
	var raw [2]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, nil, fmt.Errorf("parsing comments envelope: %w", err)
	}
	_, postChildren, err := parseListing(raw[0])
	if err != nil {
		return nil, nil, fmt.Errorf("parsing post listing: %w", err)
	}
	if len(postChildren) == 0 || postChildren[0].Kind != "t3" {
		return nil, nil, fmt.Errorf("post not found")
	}
	var rp rawPost
	if err := json.Unmarshal(postChildren[0].Data, &rp); err != nil {
		return nil, nil, fmt.Errorf("unmarshaling post: %w", err)
	}
	post := rp.toPost()

	_, commentChildren, err := parseListing(raw[1])
	if err != nil {
		return nil, nil, fmt.Errorf("parsing comment listing: %w", err)
	}
	comments := make([]Comment, 0, len(commentChildren))
	flattenComments(commentChildren, &comments)
	if err := c.expandComments(ctx, bareID, opts, commentChildren, &comments); err != nil {
		return nil, nil, fmt.Errorf("expanding comments: %w", err)
	}
	return &post, comments, nil
}

// flattenComments walks the children depth-first, appending each comment
// (kind == "t1") in encounter order. Reddit nests replies inside each
// comment's `replies` field as another listing — we recurse into it.
// "more" placeholders (kind == "more") are dropped: surfacing them up
// would force every caller to handle a sentinel type, and the agent
// callers we care about would just ignore them anyway.
func flattenComments(children []redditChild, out *[]Comment) {
	for _, child := range children {
		if child.Kind != "t1" {
			continue
		}
		// Comment data has both flat fields and an embedded `replies`
		// listing. Decode twice: once into rawComment for the flat
		// fields, once into a struct that pulls out the replies.
		var rc rawComment
		if err := json.Unmarshal(child.Data, &rc); err != nil {
			// Skip an unparsable comment rather than dropping the tree (#1150).
			log.Printf("reddit: skipping unparsable comment in tree: %v", err)
			continue
		}
		*out = append(*out, rc.toComment())

		var replyEnvelope struct {
			Replies json.RawMessage `json:"replies"`
		}
		if err := json.Unmarshal(child.Data, &replyEnvelope); err != nil {
			continue
		}
		// Reddit returns "" (string) when there are no replies. Skip.
		if len(replyEnvelope.Replies) == 0 || string(replyEnvelope.Replies) == `""` {
			continue
		}
		_, grandchildren, err := parseListing(replyEnvelope.Replies)
		if err != nil {
			continue
		}
		flattenComments(grandchildren, out)
	}
}

const (
	moreChildrenBatchSize   = 100
	continueCommentPrefix   = "continue:"
	defaultMoreRequestLimit = 10
	maxMoreRequestLimit     = 200
)

func moreRequestLimit(opts *PostCommentsOptions) int {
	if opts == nil || opts.MaxMoreRequests == 0 {
		return defaultMoreRequestLimit
	}
	if opts.MaxMoreRequests < 0 {
		return 0
	}
	if opts.MaxMoreRequests > maxMoreRequestLimit {
		return maxMoreRequestLimit
	}
	return opts.MaxMoreRequests
}

// expandComments resolves Reddit's "more" placeholders, including placeholders
// nested in replies and in subsequent morechildren responses. Requested IDs are
// deduplicated so a repeated placeholder can't create an expansion loop.
func (c *Client) expandComments(ctx context.Context, postID string, opts *PostCommentsOptions, children []redditChild, out *[]Comment) error {
	limit := moreRequestLimit(opts)
	if limit == 0 {
		return nil
	}
	requested := make(map[string]struct{})
	pending := collectMoreCommentIDs(children, requested, nil)
	for requests := 0; len(pending) > 0 && requests < limit; requests++ {
		if strings.HasPrefix(pending[0], continueCommentPrefix) {
			commentID := strings.TrimPrefix(pending[0], continueCommentPrefix)
			pending = pending[1:]
			things, err := c.fetchCommentContinuation(ctx, postID, commentID, opts)
			if err != nil {
				return err
			}
			flattenComments(things, out)
			pending = append(pending, collectMoreCommentIDs(things, requested, nil)...)
			continue
		}

		n := 0
		for n < len(pending) && n < moreChildrenBatchSize && !strings.HasPrefix(pending[n], continueCommentPrefix) {
			n++
		}
		batch := pending[:n]
		pending = pending[n:]

		q := url.Values{
			"api_type":       {"json"},
			"children":       {strings.Join(batch, ",")},
			"link_id":        {normalizePostFullname(postID)},
			"limit_children": {"false"},
			"raw_json":       {"1"},
		}
		if opts.Sort != "" {
			q.Set("sort", opts.Sort)
		}
		if opts.Depth > 0 {
			q.Set("depth", strconv.Itoa(opts.Depth))
		}
		body, err := c.publicGetContext(ctx, "/api/morechildren.json?"+q.Encode())
		if err != nil {
			return err
		}
		var result struct {
			JSON struct {
				Errors [][]string `json:"errors"`
				Data   struct {
					Things []redditChild `json:"things"`
				} `json:"data"`
			} `json:"json"`
		}
		if err := json.Unmarshal(body, &result); err != nil {
			return fmt.Errorf("parsing morechildren response: %w", err)
		}
		if len(result.JSON.Errors) > 0 {
			return fmt.Errorf("reddit morechildren error: %v", result.JSON.Errors[0])
		}
		flattenComments(result.JSON.Data.Things, out)
		pending = append(pending, collectMoreCommentIDs(result.JSON.Data.Things, requested, nil)...)
	}
	return nil
}

// fetchCommentContinuation resolves a "continue this thread" placeholder.
// These placeholders have no children for morechildren and instead name a
// comment whose subtree must be fetched through the comments endpoint.
func (c *Client) fetchCommentContinuation(ctx context.Context, postID, commentID string, opts *PostCommentsOptions) ([]redditChild, error) {
	q := url.Values{"raw_json": {"1"}}
	if opts.Sort != "" {
		q.Set("sort", opts.Sort)
	}
	if opts.Limit > 0 {
		q.Set("limit", strconv.Itoa(opts.Limit))
	}
	if opts.Depth > 0 {
		q.Set("depth", strconv.Itoa(opts.Depth))
	}
	path := "/comments/" + postID + "/_/" + commentID + ".json?" + q.Encode()
	body, err := c.publicGetContext(ctx, path)
	if err != nil {
		return nil, err
	}
	var raw [2]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("parsing comment continuation: %w", err)
	}
	_, children, err := parseListing(raw[1])
	if err != nil {
		return nil, fmt.Errorf("parsing comment continuation listing: %w", err)
	}
	return children, nil
}

type rawMoreComments struct {
	ID       string   `json:"id"`
	Children []string `json:"children"`
}

func collectMoreCommentIDs(children []redditChild, requested map[string]struct{}, out []string) []string {
	for _, child := range children {
		switch child.Kind {
		case "more":
			var more rawMoreComments
			if err := json.Unmarshal(child.Data, &more); err != nil {
				continue
			}
			if len(more.Children) == 0 {
				id := strings.TrimPrefix(strings.TrimSpace(more.ID), "t1_")
				key := continueCommentPrefix + id
				if id == "" || id == "_" {
					continue
				}
				if _, ok := requested[key]; ok {
					continue
				}
				requested[key] = struct{}{}
				out = append(out, key)
				continue
			}
			for _, id := range more.Children {
				id = strings.TrimPrefix(strings.TrimSpace(id), "t1_")
				if id == "" || id == "_" {
					continue
				}
				if _, ok := requested[id]; ok {
					continue
				}
				requested[id] = struct{}{}
				out = append(out, id)
			}
		case "t1":
			var envelope struct {
				Replies json.RawMessage `json:"replies"`
			}
			if err := json.Unmarshal(child.Data, &envelope); err != nil || len(envelope.Replies) == 0 || string(envelope.Replies) == `""` {
				continue
			}
			_, replies, err := parseListing(envelope.Replies)
			if err == nil {
				out = collectMoreCommentIDs(replies, requested, out)
			}
		}
	}
	return out
}

// normalizePostFullname accepts either a bare post id ("abc123") or a
// fullname ("t3_abc123") and returns the canonical fullname Reddit
// expects in /api/info. Returns the input unchanged if it already has
// a known kind prefix.
func normalizePostFullname(id string) string {
	id = strings.TrimSpace(id)
	if strings.HasPrefix(id, "t3_") || strings.HasPrefix(id, "t1_") {
		return id
	}
	return "t3_" + id
}
