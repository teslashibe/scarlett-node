package coordinator

type RedditRequest struct {
	Operation string `json:"operation"`
	Query     string `json:"query,omitempty"`
	Subreddit string `json:"subreddit,omitempty"`
	PostID    string `json:"post_id,omitempty"`
	Sort      string `json:"sort,omitempty"`
	Time      string `json:"time,omitempty"`
	After     string `json:"after,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Depth     int    `json:"depth,omitempty"`
}
