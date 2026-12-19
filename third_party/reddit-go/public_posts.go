package reddit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
)

// SubredditHot returns a public subreddit's hot posts.
func (c *Client) SubredditHot(subreddit string, limit int) (*PostListing, error) {
	return c.SubredditHotContext(context.Background(), subreddit, limit, "")
}

// SubredditHotAfter returns the hot page after the supplied cursor.
func (c *Client) SubredditHotAfter(subreddit string, limit int, after string) (*PostListing, error) {
	return c.SubredditHotContext(context.Background(), subreddit, limit, after)
}

// SubredditHotContext returns hot posts with caller-owned cancellation and paging.
func (c *Client) SubredditHotContext(ctx context.Context, subreddit string, limit int, after string) (*PostListing, error) {
	return c.subredditPostsContext(ctx, subreddit, "hot", limit, after)
}

// SubredditNew returns a public subreddit's newest posts.
func (c *Client) SubredditNew(subreddit string, limit int) (*PostListing, error) {
	return c.SubredditNewContext(context.Background(), subreddit, limit, "")
}

// SubredditNewAfter returns the new page after the supplied cursor.
func (c *Client) SubredditNewAfter(subreddit string, limit int, after string) (*PostListing, error) {
	return c.SubredditNewContext(context.Background(), subreddit, limit, after)
}

// SubredditNewContext returns new posts with caller-owned cancellation and paging.
func (c *Client) SubredditNewContext(ctx context.Context, subreddit string, limit int, after string) (*PostListing, error) {
	return c.subredditPostsContext(ctx, subreddit, "new", limit, after)
}

// SubredditTop returns a public subreddit's top posts.
func (c *Client) SubredditTop(subreddit string, limit int) (*PostListing, error) {
	return c.SubredditTopContext(context.Background(), subreddit, limit, "")
}

// SubredditTopAfter returns the top page after the supplied cursor.
func (c *Client) SubredditTopAfter(subreddit string, limit int, after string) (*PostListing, error) {
	return c.SubredditTopContext(context.Background(), subreddit, limit, after)
}

// SubredditTopContext returns top posts with caller-owned cancellation and paging.
func (c *Client) SubredditTopContext(ctx context.Context, subreddit string, limit int, after string) (*PostListing, error) {
	return c.subredditPostsContext(ctx, subreddit, "top", limit, after)
}

// SubredditRising returns a public subreddit's rising posts.
func (c *Client) SubredditRising(subreddit string, limit int) (*PostListing, error) {
	return c.SubredditRisingContext(context.Background(), subreddit, limit, "")
}

// SubredditRisingAfter returns the rising page after the supplied cursor.
func (c *Client) SubredditRisingAfter(subreddit string, limit int, after string) (*PostListing, error) {
	return c.SubredditRisingContext(context.Background(), subreddit, limit, after)
}

// SubredditRisingContext returns rising posts with caller-owned cancellation and paging.
func (c *Client) SubredditRisingContext(ctx context.Context, subreddit string, limit int, after string) (*PostListing, error) {
	return c.subredditPostsContext(ctx, subreddit, "rising", limit, after)
}

func (c *Client) subredditPostsContext(ctx context.Context, subreddit, sort string, limit int, after string) (*PostListing, error) {
	q := url.Values{"raw_json": {"1"}, "limit": {strconv.Itoa(limit)}}
	if after != "" {
		q.Set("after", after)
	}
	path := "/r/" + url.PathEscape(subreddit) + "/" + sort + ".json?" + q.Encode()
	body, err := c.publicGetContext(ctx, path)
	if err != nil {
		if isForbiddenReadError(err) {
			return c.listingPublicHTMLContext(ctx, subreddit, sort, after)
		}
		return nil, fmt.Errorf("fetching subreddit %s posts: %w", sort, err)
	}
	listing, children, err := parseListing(body)
	if err != nil {
		return nil, fmt.Errorf("parsing subreddit %s listing: %w", sort, err)
	}
	result := &PostListing{After: listing.Data.After, Before: listing.Data.Before}
	for _, child := range children {
		if child.Kind != "" && child.Kind != "t3" {
			continue
		}
		var rp rawPost
		if err := json.Unmarshal(child.Data, &rp); err != nil {
			return nil, fmt.Errorf("unmarshaling subreddit post: %w", err)
		}
		result.Posts = append(result.Posts, rp.toPost())
	}
	return result, nil
}
