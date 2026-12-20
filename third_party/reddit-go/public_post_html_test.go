package reddit

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func publicHTMLServerClient(server *httptest.Server) *Client {
	return New(&Options{
		HTTPClient:         server.Client(),
		MinRequestGap:      time.Nanosecond,
		PublicHTMLFallback: true,
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			req.URL.Scheme = "http"
			req.URL.Host = server.Listener.Addr().String()
			return server.Client().Transport.RoundTrip(req)
		}),
	})
}

func TestPostReadsReturnJSON403ByDefault(t *testing.T) {
	tests := []struct {
		name string
		call func(*Client) error
	}{
		{name: "posts info", call: func(c *Client) error {
			_, err := c.PostsInfo([]string{"post"})
			return err
		}},
		{name: "post comments", call: func(c *Client) error {
			_, _, err := c.PostComments("post", nil)
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var htmlRequests int
			c := publicDefaultTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/api/info" || strings.HasSuffix(req.URL.Path, ".json") {
					return publicHTMLResponse(http.StatusForbidden, []byte("blocked")), nil
				}
				htmlRequests++
				return publicHTMLResponse(http.StatusOK, nil), nil
			}))
			err := tc.call(c)
			if err == nil || !strings.Contains(err.Error(), "unexpected status 403") {
				t.Fatalf("error = %v, want JSON 403", err)
			}
			if htmlRequests != 0 {
				t.Fatalf("HTML requests = %d, want 0", htmlRequests)
			}
		})
	}
}

func TestPostInfoPublicHTMLFallback(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(*Client) ([]Post, error)
	}{
		{name: "PostInfo", call: func(c *Client) ([]Post, error) {
			post, err := c.PostInfo("post")
			if err != nil {
				return nil, err
			}
			return []Post{*post}, nil
		}},
		{name: "PostsInfo", call: func(c *Client) ([]Post, error) {
			return c.PostsInfo([]string{"t3_post"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := publicHTMLTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case "/api/info":
					return publicHTMLResponse(http.StatusForbidden, []byte("blocked")), nil
				case "/comments/post/":
					return publicHTMLResponse(http.StatusOK, readPublicHTMLFixture(t, "public_post_comments.html")), nil
				default:
					t.Fatalf("unexpected request: %s", req.URL)
					return nil, nil
				}
			}))
			posts, err := tc.call(c)
			if err != nil {
				t.Fatal(err)
			}
			if len(posts) != 1 {
				t.Fatalf("posts = %+v, want one", posts)
			}
			post := posts[0]
			if post.ID != "post" || post.Fullname != "t3_post" || post.Title != "Example post" ||
				post.Subreddit != "ChatGPT" || post.Author != "SeiryuuGR" || post.Score != 121 ||
				post.NumComments != 5 || !post.IsSelf || post.SelfText != "First paragraph\n\nSecond [paragraph](https://example.com/post)" {
				t.Fatalf("unexpected post: %+v", post)
			}
		})
	}
}

func TestPostsInfoPublicHTMLFallbackSkipsMissing(t *testing.T) {
	c := publicHTMLTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/api/info":
			return publicHTMLResponse(http.StatusForbidden, []byte("blocked")), nil
		case "/comments/post/":
			return publicHTMLResponse(http.StatusOK, readPublicHTMLFixture(t, "public_post_comments.html")), nil
		case "/comments/missing/":
			return publicHTMLResponse(http.StatusOK, []byte("<html><body>not found</body></html>")), nil
		default:
			t.Fatalf("unexpected request: %s", req.URL)
			return nil, nil
		}
	}))
	posts, err := c.PostsInfo([]string{"post", "missing"})
	if err != nil {
		t.Fatal(err)
	}
	if len(posts) != 1 || posts[0].ID != "post" {
		t.Fatalf("posts = %+v, want only the available post", posts)
	}
}

func TestPostCommentsPublicHTMLFallbackExpandsMore(t *testing.T) {
	var requests []string
	c := publicHTMLTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests = append(requests, req.URL.String())
		switch req.URL.Path {
		case "/comments/post.json":
			return publicHTMLResponse(http.StatusForbidden, []byte("blocked")), nil
		case "/comments/post/":
			assertPublicCommentOptions(t, req)
			return publicHTMLResponse(http.StatusOK, readPublicHTMLFixture(t, "public_post_comments.html")), nil
		case "/r/ChatGPT/comments/post/comment/root/":
			assertPublicCommentOptions(t, req)
			if req.URL.Query().Get("force-legacy-sct") != "1" {
				t.Fatalf("continuation lost force-legacy-sct: %s", req.URL)
			}
			return publicHTMLResponse(http.StatusOK, readPublicHTMLFixture(t, "public_comments_more1.html")), nil
		case "/r/ChatGPT/comments/post/comment/newreply/":
			assertPublicCommentOptions(t, req)
			return publicHTMLResponse(http.StatusOK, readPublicHTMLFixture(t, "public_comments_more2.html")), nil
		default:
			t.Fatalf("unexpected request: %s", req.URL)
			return nil, nil
		}
	}))
	post, comments, err := c.PostComments("post", &PostCommentsOptions{Sort: "old", Limit: 2, Depth: 4})
	if err != nil {
		t.Fatal(err)
	}
	if post == nil || post.ID != "post" || post.SelfText == "" {
		t.Fatalf("post = %+v", post)
	}
	wantIDs := []string{"root", "existing", "newreply", "deep", "last"}
	wantParents := []string{"t3_post", "t1_root", "t1_root", "t1_newreply", "t1_newreply"}
	wantDepths := []int{0, 1, 1, 2, 2}
	if len(comments) != len(wantIDs) {
		t.Fatalf("comments = %+v, want IDs %v", comments, wantIDs)
	}
	for i, comment := range comments {
		if comment.ID != wantIDs[i] || comment.ParentID != wantParents[i] || comment.Depth != wantDepths[i] || comment.LinkID != "t3_post" {
			t.Errorf("comment[%d] = %+v", i, comment)
		}
	}
	if comments[0].Body != "Root & [link](https://example.com)\n\nsecond line" || comments[0].BodyHTML == "" || comments[0].Distinguished != "moderator" {
		t.Fatalf("root comment = %+v", comments[0])
	}
	if comments[1].Body != "Existing reply" || comments[2].Body != "New reply" || comments[3].Body != "Deep reply" || comments[4].Body != "Last reply" {
		t.Fatalf("comment bodies = %+v", comments)
	}
	if len(requests) != 4 {
		t.Fatalf("requests = %v, want JSON, post page, and two continuations", requests)
	}
}

func assertPublicCommentOptions(t *testing.T, req *http.Request) {
	t.Helper()
	q := req.URL.Query()
	if q.Get("sort") != "old" || q.Get("limit") != "2" || q.Get("depth") != "4" {
		t.Fatalf("comment options not preserved: %s", req.URL)
	}
	if req.Header.Get("Cookie") != "reddit_session=fixture-session; token_v2=fixture-token" {
		t.Fatalf("cookies not preserved: %q", req.Header.Get("Cookie"))
	}
}

func TestPublicCommentDepthFilter(t *testing.T) {
	post := Post{Fullname: "t3_post"}
	comments := []Comment{
		{ID: "root", Fullname: "t1_root", ParentID: "t3_post"},
		{ID: "child", Fullname: "t1_child", ParentID: "t1_root"},
		{ID: "deep", Fullname: "t1_deep", ParentID: "t1_child"},
	}
	publicCommentDepths(comments, post)
	for i, want := range []int{0, 1, 2} {
		if comments[i].Depth != want {
			t.Fatalf("comment[%d].Depth = %d, want %d", i, comments[i].Depth, want)
		}
	}
	filtered := filterPublicCommentDepth(comments, &PostCommentsOptions{Depth: 1})
	if len(filtered) != 1 || filtered[0].ID != "root" {
		t.Fatalf("filtered = %+v, want root only", filtered)
	}

	limited := filterPublicCommentLimit([]Comment{
		{ID: "root1", Fullname: "t1_root1", ParentID: "t3_post"},
		{ID: "child1", Fullname: "t1_child1", ParentID: "t1_root1"},
		{ID: "root2", Fullname: "t1_root2", ParentID: "t3_post"},
		{ID: "child2", Fullname: "t1_child2", ParentID: "t1_root2"},
	}, post, &PostCommentsOptions{Limit: 1})
	if len(limited) != 2 || limited[0].ID != "root1" || limited[1].ID != "child1" {
		t.Fatalf("limited = %+v, want first root and its child", limited)
	}
}

func syntheticHTMLComment(id string) string {
	return fmt.Sprintf(`<shreddit-comment thingid="t1_%s" postid="t3_post" parentid="t3_post" depth="0" author="author"></shreddit-comment>`, id)
}

func syntheticHTMLMoreLink(id string) string {
	return fmt.Sprintf(`<a slot="more-comments-permalink" href="/r/ChatGPT/comments/post/comment/%s/"></a>`, id)
}

func TestPostCommentsMoreRequestCapHTML(t *testing.T) {
	initial := `<shreddit-post id="t3_post" post-title="Example post" subreddit-name="ChatGPT" author="author"></shreddit-post>` +
		syntheticHTMLComment("root") + syntheticHTMLMoreLink("root")
	for _, tc := range []struct {
		name         string
		max          int
		wantRequests int32
		wantComments int
	}{
		{name: "default", max: 0, wantRequests: 11, wantComments: 1001},
		{name: "three", max: 3, wantRequests: 4, wantComments: 301},
		{name: "negative", max: -1, wantRequests: 1, wantComments: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var htmlRequests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/comments/post.json" {
					http.Error(w, "blocked", http.StatusForbidden)
					return
				}
				htmlRequests.Add(1)
				w.Header().Set("Content-Type", "text/html")
				if req.URL.Path == "/comments/post/" {
					_, _ = io.WriteString(w, initial)
					return
				}
				const prefix = "/r/ChatGPT/comments/post/comment/"
				if !strings.HasPrefix(req.URL.Path, prefix) {
					http.NotFound(w, req)
					return
				}
				id := strings.Trim(strings.TrimPrefix(req.URL.Path, prefix), "/")
				page := 0
				if id != "root" {
					if _, err := fmt.Sscanf(id, "c%d", &page); err != nil {
						http.NotFound(w, req)
						return
					}
				}
				start := page * moreChildrenBatchSize
				end := start + moreChildrenBatchSize
				if end > syntheticCommentCount-1 {
					end = syntheticCommentCount - 1
				}
				if start < 0 || start >= end {
					http.NotFound(w, req)
					return
				}
				comments := make([]string, 0, end-start)
				for i := start; i < end; i++ {
					comments = append(comments, syntheticHTMLComment(fmt.Sprintf("comment%d", i)))
				}
				_, _ = io.WriteString(w, strings.Join(comments, ""))
				if end < syntheticCommentCount-1 {
					_, _ = io.WriteString(w, syntheticHTMLMoreLink(fmt.Sprintf("c%d", page+1)))
				}
			}))
			defer server.Close()
			client := publicHTMLServerClient(server)
			_, comments, err := client.PostComments("post", &PostCommentsOptions{MaxMoreRequests: tc.max})
			if err != nil {
				t.Fatalf("PostComments error: %v", err)
			}
			if got := htmlRequests.Load(); got != tc.wantRequests {
				t.Fatalf("HTML requests = %d, want %d", got, tc.wantRequests)
			}
			if len(comments) != tc.wantComments {
				t.Fatalf("comments = %d, want partial count %d", len(comments), tc.wantComments)
			}
		})
	}
}

func TestPublicCommentDepthsLongChain(t *testing.T) {
	post := Post{Fullname: "t3_post"}
	comments := make([]Comment, 2000)
	for i := range comments {
		id := fmt.Sprintf("comment%d", i)
		parent := "t1_" + fmt.Sprintf("comment%d", i+1)
		if i == len(comments)-1 {
			parent = post.Fullname
		}
		comments[i] = Comment{ID: id, Fullname: "t1_" + id, ParentID: parent}
	}
	start := time.Now()
	publicCommentDepths(comments, post)
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("publicCommentDepths took %s for 2,000-comment chain", elapsed)
	}
	if comments[0].Depth != 1999 || comments[len(comments)-1].Depth != 0 {
		t.Fatalf("depths were not resolved: first=%d last=%d", comments[0].Depth, comments[len(comments)-1].Depth)
	}
}
