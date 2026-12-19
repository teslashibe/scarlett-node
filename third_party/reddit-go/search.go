package reddit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
)

// SearchOptions controls a public Reddit search. After is the cursor returned
// by the previous page. Count, Sort, and Time map to Reddit's count, sort, and
// t query parameters respectively.
type SearchOptions struct {
	Limit int
	Count int
	After string
	Sort  string
	Time  string
}

// Search searches all of Reddit for posts matching the query.
func (c *Client) Search(query string, limit int) (*PostListing, error) {
	return c.SearchContext(context.Background(), query, SearchOptions{Limit: limit})
}

// SearchAfter returns the search page after the supplied cursor.
func (c *Client) SearchAfter(query string, limit int, after string) (*PostListing, error) {
	return c.SearchContext(context.Background(), query, SearchOptions{Limit: limit, After: after})
}

// SearchContext searches Reddit with explicit paging and ordering.
func (c *Client) SearchContext(ctx context.Context, query string, opts SearchOptions) (*PostListing, error) {
	q := searchQuery(query, opts)
	return c.fetchSearchPostsContext(ctx, "/search.json?"+q.Encode())
}

// SearchInSubreddit searches within a specific subreddit for posts matching the query.
func (c *Client) SearchInSubreddit(subreddit, query string, limit int) (*PostListing, error) {
	return c.SearchInSubredditContext(context.Background(), subreddit, query, SearchOptions{Limit: limit})
}

// SearchInSubredditAfter returns the subreddit search page after the supplied cursor.
func (c *Client) SearchInSubredditAfter(subreddit, query string, limit int, after string) (*PostListing, error) {
	return c.SearchInSubredditContext(context.Background(), subreddit, query, SearchOptions{Limit: limit, After: after})
}

// SearchInSubredditContext searches one subreddit with explicit paging and ordering.
func (c *Client) SearchInSubredditContext(ctx context.Context, subreddit, query string, opts SearchOptions) (*PostListing, error) {
	q := searchQuery(query, opts)
	q.Set("restrict_sr", "on")
	path := "/r/" + url.PathEscape(subreddit) + "/search.json?" + q.Encode()
	return c.fetchSearchPostsContext(ctx, path)
}

func searchQuery(query string, opts SearchOptions) url.Values {
	q := url.Values{
		"raw_json": {"1"},
		"q":        {query},
		"limit":    {strconv.Itoa(opts.Limit)},
	}
	if opts.After != "" {
		q.Set("after", opts.After)
	}
	if opts.Count > 0 {
		q.Set("count", strconv.Itoa(opts.Count))
	}
	if opts.Sort != "" {
		q.Set("sort", opts.Sort)
	}
	if opts.Time != "" {
		q.Set("t", opts.Time)
	}
	return q
}

func (c *Client) fetchSearchPostsContext(ctx context.Context, path string) (*PostListing, error) {
	body, err := c.publicGetContext(ctx, path)
	if err != nil {
		if isForbiddenReadError(err) {
			return c.searchPublicHTMLContext(ctx, path)
		}
		return nil, err
	}

	listing, children, err := parseListing(body)
	if err != nil {
		return nil, fmt.Errorf("parsing search listing: %w", err)
	}

	result := &PostListing{
		After:  listing.Data.After,
		Before: listing.Data.Before,
	}
	for _, child := range children {
		if child.Kind != "" && child.Kind != "t3" {
			continue
		}
		var rp rawPost
		if err := json.Unmarshal(child.Data, &rp); err != nil {
			return nil, fmt.Errorf("unmarshaling search result: %w", err)
		}
		result.Posts = append(result.Posts, rp.toPost())
	}
	return result, nil
}
