package reddit

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func readPublicHTMLFixture(t *testing.T, name string) []byte {
	t.Helper()
	body, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestParsePublicSearchHTML(t *testing.T) {
	listing, err := parsePublicSearchHTML(readPublicHTMLFixture(t, "public_search.html"))
	if err != nil {
		t.Fatal(err)
	}
	if listing.After != "next-search-cursor" || listing.Before != "" {
		t.Fatalf("pagination = after %q before %q", listing.After, listing.Before)
	}
	if len(listing.Posts) != 1 {
		t.Fatalf("posts = %d, want 1", len(listing.Posts))
	}
	post := listing.Posts[0]
	permalink := "/r/ChatGPT/comments/1ynv05c/do_people_seriously_believe_openai_didnt_see_this/"
	if post.ID != "1ynv05c" || post.Fullname != "t3_1ynv05c" || post.Subreddit != "ChatGPT" ||
		post.Title != "Do people seriously believe OpenAI didn't see this coming?" || post.Author != "SeiryuuGR" ||
		post.Permalink != permalink || post.URL != permalink || post.Score != 121 || post.NumComments != 71 ||
		!post.Over18 || post.Created.Unix() != 1797598979 {
		t.Fatalf("unexpected post: %+v created %s", post, post.Created)
	}
}

func TestParsePublicListingHTML(t *testing.T) {
	listing, err := parsePublicListingHTML(readPublicHTMLFixture(t, "public_listing.html"))
	if err != nil {
		t.Fatal(err)
	}
	if listing.After != "t3_1yoxu1w" || listing.Before != "" {
		t.Fatalf("pagination = after %q before %q", listing.After, listing.Before)
	}
	if len(listing.Posts) != 1 {
		t.Fatalf("posts = %d, want 1", len(listing.Posts))
	}
	post := listing.Posts[0]
	if post.ID != "1yov3vr" || post.Fullname != "t3_1yov3vr" || post.Subreddit != "OpenAI" ||
		post.Title != "..how are y'all wasting so much usage?" || post.Author != "ioweej" ||
		post.Permalink != "/r/OpenAI/comments/1yov3vr/how_are_yall_wasting_so_much_usage/" ||
		post.URL != "https://i.redd.it/4r3u9d91ek8i1.jpeg?width=640&format=jpg" || post.Domain != "i.redd.it" ||
		post.Score != 86 || post.UpvoteRatio != 0.715 || post.NumComments != 110 || post.TotalAwards != 3 ||
		!post.Over18 || !post.Stickied || post.IsSelf || post.IsVideo || post.Created.Unix() != 1797707052 {
		t.Fatalf("unexpected post: %+v created %s", post, post.Created)
	}
}

func publicHTMLTestClient(handler http.RoundTripper) *Client {
	c := New(&Options{
		Token:              "fixture-token",
		Cookies:            map[string]string{"token_v2": "fixture-token", "reddit_session": "fixture-session"},
		UserAgent:          "fixture-user-agent",
		Transport:          handler,
		PublicHTMLFallback: true,
	})
	c.minGap = 0
	return c
}

func publicDefaultTestClient(handler http.RoundTripper) *Client {
	c := New(&Options{
		Token:     "fixture-token",
		Cookies:   map[string]string{"token_v2": "fixture-token", "reddit_session": "fixture-session"},
		UserAgent: "fixture-user-agent",
		Transport: handler,
	})
	c.minGap = 0
	return c
}

func publicHTMLResponse(status int, body []byte) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(body)))}
}

func TestPublicHTMLFallbackClientIsOptIn(t *testing.T) {
	bare := New(nil)
	if bare.publicHTMLClient != bare.httpClient {
		t.Fatal("default client built a separate public HTML transport")
	}
	enabled := New(&Options{PublicHTMLFallback: true})
	if enabled.publicHTMLClient == enabled.httpClient {
		t.Fatal("opted-in default client did not build the Chrome HTML transport")
	}
}

func TestPublicReadsReturnJSON403ByDefault(t *testing.T) {
	tests := []struct {
		name string
		call func(*Client) error
	}{
		{name: "search", call: func(c *Client) error {
			_, err := c.Search("OpenAI", 25)
			return err
		}},
		{name: "subreddit search", call: func(c *Client) error {
			_, err := c.SearchInSubreddit("OpenAI", "OpenAI", 25)
			return err
		}},
		{name: "hot", call: func(c *Client) error {
			_, err := c.SubredditHot("OpenAI", 25)
			return err
		}},
		{name: "new", call: func(c *Client) error {
			_, err := c.SubredditNew("OpenAI", 25)
			return err
		}},
		{name: "top", call: func(c *Client) error {
			_, err := c.SubredditTop("OpenAI", 25)
			return err
		}},
		{name: "rising", call: func(c *Client) error {
			_, err := c.SubredditRising("OpenAI", 25)
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var htmlRequests int
			c := publicDefaultTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if strings.HasSuffix(req.URL.Path, ".json") {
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

func TestSearchPublicHTMLFallback(t *testing.T) {
	tests := []struct {
		name         string
		call         func(*Client) (*PostListing, error)
		wantPath     string
		wantCursor   string
		wantRestrict string
	}{
		{name: "global", call: func(c *Client) (*PostListing, error) { return c.Search("OpenAI", 25) }, wantPath: "/search/"},
		{name: "scoped", call: func(c *Client) (*PostListing, error) { return c.SearchInSubreddit("OpenAI", "OpenAI", 25) }, wantPath: "/r/OpenAI/search/", wantRestrict: "on"},
		{name: "global after", call: func(c *Client) (*PostListing, error) { return c.SearchAfter("OpenAI", 25, "next-search-cursor") }, wantPath: "/search/", wantCursor: "next-search-cursor"},
		{name: "scoped after", call: func(c *Client) (*PostListing, error) {
			return c.SearchInSubredditAfter("OpenAI", "OpenAI", 25, "next-search-cursor")
		}, wantPath: "/r/OpenAI/search/", wantCursor: "next-search-cursor", wantRestrict: "on"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var requests int
			c := publicHTMLTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
				requests++
				if strings.HasSuffix(req.URL.Path, ".json") {
					return publicHTMLResponse(http.StatusForbidden, []byte("blocked")), nil
				}
				if req.URL.Host != "www.reddit.com" || req.URL.Path != tc.wantPath {
					t.Fatalf("unexpected fallback URL: %s", req.URL)
				}
				q := req.URL.Query()
				if q.Get("q") != "OpenAI" || q.Get("type") != "posts" || q.Get("cursor") != tc.wantCursor || q.Get("restrict_sr") != tc.wantRestrict {
					t.Fatalf("unexpected fallback query: %s", req.URL.RawQuery)
				}
				if q.Has("after") || q.Has("limit") || q.Has("raw_json") {
					t.Fatalf("JSON-only query leaked into fallback: %s", req.URL.RawQuery)
				}
				if req.Header.Get("User-Agent") != "fixture-user-agent" || req.Header.Get("Cookie") != "reddit_session=fixture-session; token_v2=fixture-token" {
					t.Fatalf("session headers not preserved: UA %q cookie %q", req.Header.Get("User-Agent"), req.Header.Get("Cookie"))
				}
				if accept := req.Header.Get("Accept"); !strings.Contains(accept, "text/html") {
					t.Fatalf("Accept = %q, want HTML", accept)
				}
				return publicHTMLResponse(http.StatusOK, readPublicHTMLFixture(t, "public_search.html")), nil
			}))
			listing, err := tc.call(c)
			if err != nil {
				t.Fatal(err)
			}
			if len(listing.Posts) != 1 || listing.After != "next-search-cursor" || requests != 2 {
				t.Fatalf("listing = %+v requests = %d", listing, requests)
			}
		})
	}
}

func TestSubredditPostsPublicHTMLFallback(t *testing.T) {
	for _, sort := range []string{"hot", "new", "top", "rising"} {
		for _, after := range []string{"", "t3_1yoxu1w"} {
			t.Run(sort+"/after="+after, func(t *testing.T) {
				c := publicHTMLTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
					if strings.HasSuffix(req.URL.Path, ".json") {
						return publicHTMLResponse(http.StatusForbidden, []byte("blocked")), nil
					}
					q := req.URL.Query()
					if after == "" {
						if req.URL.Path != "/r/OpenAI/"+sort+"/" {
							t.Fatalf("initial fallback URL = %s", req.URL)
						}
					} else {
						if req.URL.Path != "/svc/shreddit/community-more-posts/"+sort+"/" || q.Get("after") != "dDNfMXlveHUxdw==" || q.Get("name") != "OpenAI" || q.Get("feedLength") != "0" || q.Get("t") != "DAY" {
							t.Fatalf("next fallback URL = %s", req.URL)
						}
					}
					if req.Header.Get("Cookie") != "reddit_session=fixture-session; token_v2=fixture-token" {
						t.Fatalf("cookies not preserved: %q", req.Header.Get("Cookie"))
					}
					return publicHTMLResponse(http.StatusOK, readPublicHTMLFixture(t, "public_listing.html")), nil
				}))
				listing, err := c.subredditPostsContext(context.Background(), "OpenAI", sort, 25, after)
				if err != nil {
					t.Fatal(err)
				}
				if len(listing.Posts) != 1 || listing.After != "t3_1yoxu1w" {
					t.Fatalf("listing = %+v", listing)
				}
			})
		}
	}
}

func TestSearchUsesJSONBeforeHTML(t *testing.T) {
	c := publicHTMLTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "www.reddit.com" {
			t.Fatalf("unexpected HTML request: %s", req.URL)
		}
		body := `{"kind":"Listing","data":{"after":"json-after","before":null,"children":[{"kind":"t3","data":{"id":"jsonpost","name":"t3_jsonpost","title":"JSON post"}}]}}`
		return publicHTMLResponse(http.StatusOK, []byte(body)), nil
	}))
	listing, err := c.Search("OpenAI", 25)
	if err != nil {
		t.Fatal(err)
	}
	if listing.After != "json-after" || len(listing.Posts) != 1 || listing.Posts[0].Fullname != "t3_jsonpost" {
		t.Fatalf("listing = %+v", listing)
	}
}

func TestSubredditPostsUsesJSONBeforeHTML(t *testing.T) {
	c := publicHTMLTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "www.reddit.com" {
			t.Fatalf("unexpected HTML request: %s", req.URL)
		}
		body := `{"kind":"Listing","data":{"after":"json-after","before":null,"children":[{"kind":"t3","data":{"id":"jsonpost","name":"t3_jsonpost","title":"JSON post"}}]}}`
		return publicHTMLResponse(http.StatusOK, []byte(body)), nil
	}))
	listing, err := c.SubredditNew("OpenAI", 25)
	if err != nil {
		t.Fatal(err)
	}
	if listing.After != "json-after" || len(listing.Posts) != 1 || listing.Posts[0].Fullname != "t3_jsonpost" {
		t.Fatalf("listing = %+v", listing)
	}
}

func TestParsePublicSearchHTMLMultipleCards(t *testing.T) {
	fixture := readPublicHTMLFixture(t, "public_search.html")
	body := append(append([]byte(nil), fixture...), fixture...)
	listing, err := parsePublicSearchHTML(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(listing.Posts) != 2 || listing.Posts[0].NumComments != 71 || listing.Posts[1].NumComments != 71 {
		t.Fatalf("listing = %+v", listing)
	}
}

func TestPublicHTMLChallengeIsAnError(t *testing.T) {
	c := publicHTMLTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, ".json") {
			return publicHTMLResponse(http.StatusForbidden, []byte("blocked")), nil
		}
		return publicHTMLResponse(http.StatusOK, []byte(`<html><title>Reddit - Prove your humanity</title></html>`)), nil
	}))
	if _, err := c.Search("OpenAI", 25); err == nil || !strings.Contains(err.Error(), "challenge") {
		t.Fatalf("error = %v, want challenge error", err)
	}
}

func TestSubredditPostsRejectsInvalidInput(t *testing.T) {
	c := publicHTMLTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected request: %s", req.URL)
		return nil, nil
	}))
	if _, err := c.listingPublicHTMLContext(context.Background(), "OpenAI", "controversial", ""); err == nil {
		t.Fatal("expected invalid sort error")
	}
	if _, err := c.listingPublicHTMLContext(context.Background(), "bad/sub", "hot", ""); err == nil {
		t.Fatal("expected invalid subreddit error")
	}
}

func TestPublicSearchPath(t *testing.T) {
	path, err := publicSearchPath("/r/OpenAI/search.json?raw_json=1&restrict_sr=on&q=OpenAI&limit=25&after=cursor")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(path)
	if u.Path != "/r/OpenAI/search/" || u.Query().Get("cursor") != "cursor" || u.Query().Get("type") != "posts" || u.Query().Get("restrict_sr") != "on" {
		t.Fatalf("path = %s", path)
	}
}

func TestPublicHTMLTime(t *testing.T) {
	want := time.Date(2026, 12, 19, 19, 4, 12, 140000000, time.UTC)
	if got := publicHTMLTime("2026-12-19T19:04:12.140000+0000"); !got.Equal(want) {
		t.Fatalf("time = %s, want %s", got, want)
	}
}

func TestWWWRequestsOmitBearerWhileOAuthKeepsBearer(t *testing.T) {
	c := publicHTMLTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "www.reddit.com":
			if got := req.Header.Get("Authorization"); got != "" {
				t.Fatalf("www.reddit.com sent Authorization %q, want empty", got)
			}
			if !strings.Contains(req.Header.Get("Cookie"), "reddit_session=fixture-session") {
				t.Fatalf("www.reddit.com missing Cookie header: %q", req.Header.Get("Cookie"))
			}
			return publicHTMLResponse(http.StatusOK, []byte(`[{"kind":"Listing","data":{"children":[{"kind":"t3","data":{"id":"abc","name":"t3_abc","title":"post"}}]}},{"kind":"Listing","data":{"children":[]}}]`)), nil
		case "oauth.reddit.com":
			if got := req.Header.Get("Authorization"); got != "Bearer fixture-token" {
				t.Fatalf("oauth.reddit.com Authorization = %q, want Bearer fixture-token", got)
			}
			return publicHTMLResponse(http.StatusOK, []byte(`{"id":"u1","name":"user1"}`)), nil
		default:
			t.Fatalf("unexpected host: %s", req.URL.Host)
			return nil, nil
		}
	}))
	if _, _, err := c.PostComments("abc", &PostCommentsOptions{Limit: 5}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Me(); err != nil {
		t.Fatal(err)
	}
}

func TestProxy502AndGatewayFailuresAutoRetry(t *testing.T) {
	// 1. JSON read retries a Webshare proxyconnect 502 error.
	var jsonCalls int
	cJSON := publicDefaultTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		jsonCalls++
		if jsonCalls == 1 {
			return nil, errors.New("proxyconnect tcp: dial tcp 1.2.3.4:80: Bad Gateway")
		}
		return publicHTMLResponse(http.StatusOK, []byte(`[{"kind":"Listing","data":{"children":[{"kind":"t3","data":{"id":"abc","name":"t3_abc","title":"post"}}]}},{"kind":"Listing","data":{"children":[]}}]`)), nil
	}))
	if _, _, err := cJSON.PostComments("abc", &PostCommentsOptions{Limit: 1}); err != nil || jsonCalls != 2 {
		t.Fatalf("JSON proxy 502 retry: calls=%d err=%v", jsonCalls, err)
	}

	// 2. HTML fallback retries both a SOCKS5 tunnel error and an HTTP 502 response.
	var htmlCalls int
	cHTML := publicHTMLTestClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, ".json") {
			return publicHTMLResponse(http.StatusForbidden, []byte("blocked")), nil
		}
		htmlCalls++
		switch htmlCalls {
		case 1:
			return nil, errors.New("socks connect tcp p.webshare.io:1080->www.reddit.com:443: unknown error general SOCKS server failure")
		case 2:
			return publicHTMLResponse(http.StatusBadGateway, []byte("Bad Gateway")), nil
		default:
			return publicHTMLResponse(http.StatusOK, readPublicHTMLFixture(t, "public_search.html")), nil
		}
	}))
	listing, err := cHTML.Search("OpenAI", 25)
	if err != nil || len(listing.Posts) != 1 || htmlCalls != 3 {
		t.Fatalf("HTML 502 retry: calls=%d posts=%d err=%v", htmlCalls, len(listing.Posts), err)
	}
}
