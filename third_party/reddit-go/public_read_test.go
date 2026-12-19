package reddit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func publicReadResponse(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func publicReadClient(handler func(*http.Request) (*http.Response, error)) *Client {
	return New(&Options{
		MinRequestGap: time.Nanosecond,
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return handler(req)
		}),
	})
}

func publicPostListing(id, after string) string {
	return fmt.Sprintf(`{"kind":"Listing","data":{"after":%q,"before":null,"children":[{"kind":"t3","data":{"id":%q,"name":"t3_%s","title":"public post","subreddit":"golang"}}]}}`, after, id, id)
}

func requirePublicPostRequest(t *testing.T, req *http.Request, path string, query url.Values) {
	t.Helper()
	if req.URL.Scheme != "https" || req.URL.Host != "www.reddit.com" {
		t.Fatalf("request URL = %s, want public www.reddit.com URL", req.URL)
	}
	if req.URL.EscapedPath() != path {
		t.Fatalf("request path = %q, want %q", req.URL.EscapedPath(), path)
	}
	for key, values := range query {
		if got := req.URL.Query()[key]; !equalStrings(got, values) {
			t.Errorf("query %s = %v, want %v (full query %s)", key, got, values, req.URL.RawQuery)
		}
	}
	if got := req.Header.Get("Authorization"); got != "" {
		t.Errorf("public request sent Authorization header %q", got)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestPublicSubredditListings(t *testing.T) {
	tests := []struct {
		name string
		sort string
		call func(*Client, context.Context, string) (*PostListing, error)
	}{
		{name: "hot", sort: "hot", call: func(c *Client, ctx context.Context, after string) (*PostListing, error) {
			return c.SubredditHotContext(ctx, "go/lang", 25, after)
		}},
		{name: "hot after", sort: "hot", call: func(c *Client, _ context.Context, after string) (*PostListing, error) {
			return c.SubredditHotAfter("go/lang", 25, after)
		}},
		{name: "new", sort: "new", call: func(c *Client, ctx context.Context, after string) (*PostListing, error) {
			return c.SubredditNewContext(ctx, "go/lang", 25, after)
		}},
		{name: "new after", sort: "new", call: func(c *Client, _ context.Context, after string) (*PostListing, error) {
			return c.SubredditNewAfter("go/lang", 25, after)
		}},
		{name: "top", sort: "top", call: func(c *Client, ctx context.Context, after string) (*PostListing, error) {
			return c.SubredditTopContext(ctx, "go/lang", 25, after)
		}},
		{name: "top after", sort: "top", call: func(c *Client, _ context.Context, after string) (*PostListing, error) {
			return c.SubredditTopAfter("go/lang", 25, after)
		}},
		{name: "rising", sort: "rising", call: func(c *Client, ctx context.Context, after string) (*PostListing, error) {
			return c.SubredditRisingContext(ctx, "go/lang", 25, after)
		}},
		{name: "rising after", sort: "rising", call: func(c *Client, _ context.Context, after string) (*PostListing, error) {
			return c.SubredditRisingAfter("go/lang", 25, after)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := publicReadClient(func(req *http.Request) (*http.Response, error) {
				requirePublicPostRequest(t, req, "/r/go%2Flang/"+test.sort+".json", url.Values{
					"raw_json": {"1"}, "limit": {"25"}, "after": {"t3_cursor"},
				})
				return publicReadResponse(publicPostListing("abc", "next-cursor")), nil
			})
			listing, err := test.call(client, context.Background(), "t3_cursor")
			if err != nil {
				t.Fatalf("public listing error: %v", err)
			}
			if listing.After != "next-cursor" || len(listing.Posts) != 1 || listing.Posts[0].ID != "abc" {
				t.Fatalf("listing = %+v, want one decoded post and next cursor", listing)
			}
		})
	}
}

func TestPublicSubredditLegacyListings(t *testing.T) {
	calls := 0
	client := publicReadClient(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Query().Get("after") != "" {
			t.Errorf("first page unexpectedly sent after=%q", req.URL.Query().Get("after"))
		}
		return publicReadResponse(publicPostListing("abc", "")), nil
	})
	for name, call := range map[string]func() (*PostListing, error){
		"hot":    func() (*PostListing, error) { return client.SubredditHot("golang", 5) },
		"new":    func() (*PostListing, error) { return client.SubredditNew("golang", 5) },
		"top":    func() (*PostListing, error) { return client.SubredditTop("golang", 5) },
		"rising": func() (*PostListing, error) { return client.SubredditRising("golang", 5) },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := call(); err != nil {
				t.Fatalf("legacy public listing error: %v", err)
			}
		})
	}
	if calls != 4 {
		t.Fatalf("requests = %d, want 4", calls)
	}
}

func TestPublicSearchVariants(t *testing.T) {
	tests := []struct {
		name string
		path string
		call func(*Client, context.Context) (*PostListing, error)
	}{
		{name: "global context", path: "/search.json", call: func(c *Client, ctx context.Context) (*PostListing, error) {
			return c.SearchContext(ctx, "golang generics", SearchOptions{Limit: 30, Count: 30, After: "t3_old", Sort: "new", Time: "week"})
		}},
		{name: "global after", path: "/search.json", call: func(c *Client, _ context.Context) (*PostListing, error) {
			return c.SearchAfter("golang generics", 30, "t3_old")
		}},
		{name: "subreddit context", path: "/r/go%2Flang/search.json", call: func(c *Client, ctx context.Context) (*PostListing, error) {
			return c.SearchInSubredditContext(ctx, "go/lang", "golang generics", SearchOptions{Limit: 30, Count: 30, After: "t3_old", Sort: "new", Time: "week"})
		}},
		{name: "subreddit after", path: "/r/go%2Flang/search.json", call: func(c *Client, _ context.Context) (*PostListing, error) {
			return c.SearchInSubredditAfter("go/lang", "golang generics", 30, "t3_old")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := publicReadClient(func(req *http.Request) (*http.Response, error) {
				requirePublicPostRequest(t, req, test.path, url.Values{
					"raw_json": {"1"}, "q": {"golang generics"}, "limit": {"30"}, "after": {"t3_old"},
				})
				if strings.HasPrefix(test.path, "/r/") && req.URL.Query().Get("restrict_sr") != "on" {
					t.Errorf("subreddit search restrict_sr = %q, want on", req.URL.Query().Get("restrict_sr"))
				}
				return publicReadResponse(publicPostListing("abc", "next-cursor")), nil
			})
			listing, err := test.call(client, context.Background())
			if err != nil {
				t.Fatalf("search error: %v", err)
			}
			if listing.After != "next-cursor" || len(listing.Posts) != 1 {
				t.Fatalf("listing = %+v, want decoded result and cursor", listing)
			}
		})
	}
}

func TestPublicSearchOrderingOptions(t *testing.T) {
	client := publicReadClient(func(req *http.Request) (*http.Response, error) {
		requirePublicPostRequest(t, req, "/search.json", url.Values{
			"count": {"30"}, "sort": {"new"}, "t": {"week"},
		})
		return publicReadResponse(publicPostListing("abc", "")), nil
	})
	if _, err := client.SearchContext(context.Background(), "query", SearchOptions{Limit: 30, Count: 30, Sort: "new", Time: "week"}); err != nil {
		t.Fatalf("SearchContext error: %v", err)
	}
}

func TestPublicPostInfoVariants(t *testing.T) {
	for _, test := range []struct {
		name string
		call func(*Client, context.Context) error
	}{
		{name: "post info", call: func(c *Client, ctx context.Context) error {
			post, err := c.PostInfoContext(ctx, "abc")
			if err == nil && post.ID != "abc" {
				t.Fatalf("post ID = %q, want abc", post.ID)
			}
			return err
		}},
		{name: "posts info", call: func(c *Client, ctx context.Context) error {
			posts, err := c.PostsInfoContext(ctx, []string{"t3_abc"})
			if err == nil && (len(posts) != 1 || posts[0].ID != "abc") {
				t.Fatalf("posts = %+v, want abc", posts)
			}
			return err
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := publicReadClient(func(req *http.Request) (*http.Response, error) {
				requirePublicPostRequest(t, req, "/api/info", url.Values{
					"raw_json": {"1"}, "id": {"t3_abc"},
				})
				return publicReadResponse(publicPostListing("abc", "")), nil
			})
			if err := test.call(client, context.Background()); err != nil {
				t.Fatalf("post info error: %v", err)
			}
		})
	}
}

func TestPublicPostsInfoChunksRequests(t *testing.T) {
	ids := make([]string, 101)
	for i := range ids {
		ids[i] = fmt.Sprintf("post%d", i)
	}
	var mu sync.Mutex
	var idCounts []int
	client := publicReadClient(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "www.reddit.com" || req.URL.Path != "/api/info" {
			t.Fatalf("unexpected request URL %s", req.URL)
		}
		count := len(strings.Split(req.URL.Query().Get("id"), ","))
		mu.Lock()
		idCounts = append(idCounts, count)
		mu.Unlock()
		return publicReadResponse(`{"kind":"Listing","data":{"children":[]}}`), nil
	})
	if _, err := client.PostsInfo(ids); err != nil {
		t.Fatalf("PostsInfo error: %v", err)
	}
	if len(idCounts) != 2 || idCounts[0] != 100 || idCounts[1] != 1 {
		t.Fatalf("request chunk sizes = %v, want [100 1]", idCounts)
	}
}

func commentThing(id, parent string, replies string) string {
	return fmt.Sprintf(`{"kind":"t1","data":{"id":%q,"name":"t1_%s","parent_id":%q,"link_id":"t3_post","body":%q,"replies":%s}}`, id, id, parent, "comment "+id, replies)
}

func moreThing(ids ...string) string {
	raw, _ := json.Marshal(ids)
	return fmt.Sprintf(`{"kind":"more","data":{"id":"_","children":%s}}`, raw)
}

func continueThing(id string) string {
	return fmt.Sprintf(`{"kind":"more","data":{"id":%q,"children":[]}}`, id)
}

func TestPostCommentsExpandsMoreRecursively(t *testing.T) {
	nestedMore := `{"kind":"Listing","data":{"children":[` + moreThing("child3") + `]}}`
	initial := `[` + publicPostListing("post", "") + `,{"kind":"Listing","data":{"children":[` +
		commentThing("parent", "t3_post", `{"kind":"Listing","data":{"children":[`+moreThing("child1")+`]}}`) + `,` +
		moreThing("child2") + `]}}]`
	var moreRequests []string
	client := publicReadClient(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/comments/post.json":
			requirePublicPostRequest(t, req, "/comments/post.json", url.Values{
				"raw_json": {"1"}, "limit": {"2"}, "depth": {"4"}, "sort": {"old"},
			})
			return publicReadResponse(initial), nil
		case "/api/morechildren.json":
			requirePublicPostRequest(t, req, "/api/morechildren.json", url.Values{
				"api_type": {"json"}, "link_id": {"t3_post"}, "limit_children": {"false"},
				"raw_json": {"1"}, "depth": {"4"}, "sort": {"old"},
			})
			ids := req.URL.Query().Get("children")
			moreRequests = append(moreRequests, ids)
			switch ids {
			case "child1,child2":
				body := `{"json":{"errors":[],"data":{"things":[` +
					commentThing("child1", "t1_parent", nestedMore) + `,` + commentThing("child2", "t3_post", `""`) + `]}}}`
				return publicReadResponse(body), nil
			case "child3":
				body := `{"json":{"errors":[],"data":{"things":[` + commentThing("child3", "t1_child1", `""`) + `]}}}`
				return publicReadResponse(body), nil
			default:
				t.Fatalf("unexpected morechildren IDs %q", ids)
			}
		default:
			t.Fatalf("unexpected request path %q", req.URL.Path)
		}
		return nil, errors.New("unexpected request")
	})
	post, comments, err := client.PostCommentsContext(context.Background(), "post", &PostCommentsOptions{Limit: 2, Depth: 4, Sort: "old"})
	if err != nil {
		t.Fatalf("PostCommentsContext error: %v", err)
	}
	if post.ID != "post" {
		t.Fatalf("post ID = %q, want post", post.ID)
	}
	wantIDs := []string{"parent", "child1", "child2", "child3"}
	if len(comments) != len(wantIDs) {
		t.Fatalf("comments = %+v, want IDs %v", comments, wantIDs)
	}
	for i, want := range wantIDs {
		if comments[i].ID != want {
			t.Errorf("comment[%d].ID = %q, want %q", i, comments[i].ID, want)
		}
	}
	if len(moreRequests) != 2 || moreRequests[0] != "child1,child2" || moreRequests[1] != "child3" {
		t.Fatalf("morechildren requests = %v, want recursive batches", moreRequests)
	}
}

func TestPostCommentsExpandsContinueThread(t *testing.T) {
	initial := `[` + publicPostListing("post", "") + `,{"kind":"Listing","data":{"children":[` + continueThing("child1") + `]}}]`
	continuation := `[` + publicPostListing("post", "") + `,{"kind":"Listing","data":{"children":[` + commentThing("child1", "t1_parent", `""`) + `]}}]`
	client := publicReadClient(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/comments/post.json":
			return publicReadResponse(initial), nil
		case "/comments/post/_/child1.json":
			requirePublicPostRequest(t, req, "/comments/post/_/child1.json", url.Values{"raw_json": {"1"}})
			return publicReadResponse(continuation), nil
		default:
			t.Fatalf("unexpected request path %q", req.URL.Path)
		}
		return nil, errors.New("unexpected request")
	})
	_, comments, err := client.PostCommentsContext(context.Background(), "post", nil)
	if err != nil {
		t.Fatalf("PostCommentsContext error: %v", err)
	}
	if len(comments) != 1 || comments[0].ID != "child1" {
		t.Fatalf("comments = %+v, want continued child1", comments)
	}
}

func TestPostCommentsMoreErrorIsReturned(t *testing.T) {
	initial := `[` + publicPostListing("post", "") + `,{"kind":"Listing","data":{"children":[` + moreThing("child1") + `]}}]`
	client := publicReadClient(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/comments/post.json" {
			return publicReadResponse(initial), nil
		}
		return publicReadResponse(`{"json":{"errors":[["RATELIMIT","slow down","children"]],"data":{"things":[]}}}`), nil
	})
	_, _, err := client.PostComments("post", nil)
	if err == nil || !strings.Contains(err.Error(), "RATELIMIT") {
		t.Fatalf("PostComments error = %v, want morechildren RATELIMIT", err)
	}
}

func TestPublicReadCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name string
		call func(*Client) error
	}{
		{name: "hot", call: func(c *Client) error {
			_, err := c.SubredditHotContext(ctx, "golang", 1, "")
			return err
		}},
		{name: "search", call: func(c *Client) error {
			_, err := c.SearchContext(ctx, "query", SearchOptions{Limit: 1})
			return err
		}},
		{name: "subreddit search", call: func(c *Client) error {
			_, err := c.SearchInSubredditContext(ctx, "golang", "query", SearchOptions{Limit: 1})
			return err
		}},
		{name: "post info", call: func(c *Client) error {
			_, err := c.PostInfoContext(ctx, "abc")
			return err
		}},
		{name: "posts info", call: func(c *Client) error {
			_, err := c.PostsInfoContext(ctx, []string{"abc"})
			return err
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := publicReadClient(func(req *http.Request) (*http.Response, error) {
				t.Fatal("canceled public read reached transport")
				return nil, nil
			})
			if err := test.call(client); !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want context.Canceled", err)
			}
		})
	}
}

func TestOptionsHTTPClientAndTransportInjection(t *testing.T) {
	t.Run("custom HTTP client", func(t *testing.T) {
		httpClient := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return publicReadResponse(publicPostListing("abc", "")), nil
		})}
		client := New(&Options{HTTPClient: httpClient, MinRequestGap: time.Nanosecond})
		if client.httpClient != httpClient {
			t.Fatal("New did not retain the supplied HTTP client")
		}
		if _, err := client.SubredditHot("golang", 1); err != nil {
			t.Fatalf("request through custom HTTP client: %v", err)
		}
	})

	t.Run("transport does not mutate supplied HTTP client", func(t *testing.T) {
		httpClient := &http.Client{}
		transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return publicReadResponse(publicPostListing("abc", "")), nil
		})
		client := New(&Options{HTTPClient: httpClient, Transport: transport, MinRequestGap: time.Nanosecond})
		if client.httpClient == httpClient {
			t.Fatal("New mutated rather than copied the supplied HTTP client")
		}
		if httpClient.Transport != nil {
			t.Fatal("supplied HTTP client's Transport was overwritten")
		}
		if _, err := client.SubredditHot("golang", 1); err != nil {
			t.Fatalf("request through custom transport: %v", err)
		}
	})
}

const syntheticCommentCount = 10000

func TestMoreRequestLimit(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts *PostCommentsOptions
		want int
	}{
		{name: "nil", opts: nil, want: 10},
		{name: "default", opts: &PostCommentsOptions{}, want: 10},
		{name: "three", opts: &PostCommentsOptions{MaxMoreRequests: 3}, want: 3},
		{name: "negative", opts: &PostCommentsOptions{MaxMoreRequests: -1}, want: 0},
		{name: "maximum", opts: &PostCommentsOptions{MaxMoreRequests: 200}, want: 200},
		{name: "clamped", opts: &PostCommentsOptions{MaxMoreRequests: 201}, want: 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := moreRequestLimit(tc.opts); got != tc.want {
				t.Fatalf("moreRequestLimit = %d, want %d", got, tc.want)
			}
		})
	}
}

func publicReadServerClient(server *httptest.Server) *Client {
	return New(&Options{
		HTTPClient:    server.Client(),
		MinRequestGap: time.Nanosecond,
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = server.Listener.Addr().String()
			return server.Client().Transport.RoundTrip(req)
		}),
	})
}

func syntheticMoreJSONPage(t *testing.T) string {
	t.Helper()
	placeholders := make([]string, 0, syntheticCommentCount/moreChildrenBatchSize)
	for start := 0; start < syntheticCommentCount; start += moreChildrenBatchSize {
		ids := make([]string, 0, moreChildrenBatchSize)
		for i := start; i < start+moreChildrenBatchSize; i++ {
			ids = append(ids, fmt.Sprintf("comment%d", i))
		}
		placeholders = append(placeholders, moreThing(ids...))
	}
	return `[` + publicPostListing("post", "") + `,{"kind":"Listing","data":{"children":[` + strings.Join(placeholders, ",") + `]}}]`
}

func TestPostCommentsMoreRequestCapJSON(t *testing.T) {
	initial := syntheticMoreJSONPage(t)
	for _, tc := range []struct {
		name         string
		max          int
		wantRequests int32
		wantComments int
	}{
		{name: "default", max: 0, wantRequests: 11, wantComments: 1000},
		{name: "three", max: 3, wantRequests: 4, wantComments: 300},
		{name: "negative", max: -1, wantRequests: 1, wantComments: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				requests.Add(1)
				switch req.URL.Path {
				case "/comments/post.json":
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, initial)
				case "/api/morechildren.json":
					ids := strings.Split(req.URL.Query().Get("children"), ",")
					things := make([]string, 0, len(ids))
					for _, id := range ids {
						things = append(things, commentThing(id, "t3_post", `""`))
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"json":{"errors":[],"data":{"things":[`+strings.Join(things, ",")+`]}}}`)
				default:
					http.NotFound(w, req)
				}
			}))
			defer server.Close()
			client := publicReadServerClient(server)
			_, comments, err := client.PostCommentsContext(context.Background(), "post", &PostCommentsOptions{MaxMoreRequests: tc.max})
			if err != nil {
				t.Fatalf("PostCommentsContext error: %v", err)
			}
			if got := requests.Load(); got != tc.wantRequests {
				t.Fatalf("requests = %d, want %d", got, tc.wantRequests)
			}
			if len(comments) != tc.wantComments {
				t.Fatalf("comments = %d, want partial count %d", len(comments), tc.wantComments)
			}
		})
	}
}

func TestPostCommentsContinuationRequestCapJSON(t *testing.T) {
	initial := `[` + publicPostListing("post", "") + `,{"kind":"Listing","data":{"children":[` + continueThing("comment0") + `]}}]`
	for _, tc := range []struct {
		name         string
		max          int
		wantRequests int32
		wantComments int
	}{
		{name: "default", max: 0, wantRequests: 11, wantComments: 10},
		{name: "three", max: 3, wantRequests: 4, wantComments: 3},
		{name: "negative", max: -1, wantRequests: 1, wantComments: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				requests.Add(1)
				w.Header().Set("Content-Type", "application/json")
				if req.URL.Path == "/comments/post.json" {
					_, _ = io.WriteString(w, initial)
					return
				}
				const prefix = "/comments/post/_/"
				if !strings.HasPrefix(req.URL.Path, prefix) || !strings.HasSuffix(req.URL.Path, ".json") {
					http.NotFound(w, req)
					return
				}
				id := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, prefix), ".json")
				var index int
				if _, err := fmt.Sscanf(id, "comment%d", &index); err != nil || index < 0 || index >= syntheticCommentCount {
					http.NotFound(w, req)
					return
				}
				replies := `""`
				if index+1 < syntheticCommentCount {
					replies = `{"kind":"Listing","data":{"children":[` + continueThing(fmt.Sprintf("comment%d", index+1)) + `]}}`
				}
				page := `[` + publicPostListing("post", "") + `,{"kind":"Listing","data":{"children":[` + commentThing(id, "t1_parent", replies) + `]}}]`
				_, _ = io.WriteString(w, page)
			}))
			defer server.Close()
			client := publicReadServerClient(server)
			_, comments, err := client.PostCommentsContext(context.Background(), "post", &PostCommentsOptions{MaxMoreRequests: tc.max})
			if err != nil {
				t.Fatalf("PostCommentsContext error: %v", err)
			}
			if got := requests.Load(); got != tc.wantRequests {
				t.Fatalf("requests = %d, want %d", got, tc.wantRequests)
			}
			if len(comments) != tc.wantComments {
				t.Fatalf("comments = %d, want partial count %d", len(comments), tc.wantComments)
			}
		})
	}
}
