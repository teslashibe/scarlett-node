package worker

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/teslashibe/scarlett-node/internal/coordinator"
)

func TestRedditSearchSortTimeAndInitialAfter(t *testing.T) {
	omitted := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 25}
	rawOmitted, err := json.Marshal(omitted)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawOmitted), `"time"`) || strings.Contains(string(rawOmitted), `"after"`) || strings.Contains(string(rawOmitted), `"sort"`) {
		t.Fatalf("unexpected optional fields in %s", rawOmitted)
	}
	if got := redditInitialTarget(omitted); got != "/search.json?limit=25&q=bitcoin&raw_json=1" {
		t.Fatalf("omitted search target = %q", got)
	}

	for _, sort := range []string{"", "relevance", "hot", "top", "new", "comments"} {
		for _, window := range []string{"", "hour", "day", "week", "month", "year", "all"} {
			req := coordinator.RedditRequest{Operation: "search", Query: "scarlett", Sort: sort, Time: window, After: "t3_start1", Limit: 10}
			if !validRedditPublicRequest(&req) {
				t.Fatalf("rejected valid search request %+v", req)
			}
			subReq := coordinator.RedditRequest{Operation: "subreddit_search", Subreddit: "golang", Query: "scarlett", Sort: sort, Time: window, After: "t3_start1", Limit: 10}
			if !validRedditPublicRequest(&subReq) {
				t.Fatalf("rejected valid subreddit_search request %+v", subReq)
			}
		}
	}

	for _, invalid := range []coordinator.RedditRequest{
		{Operation: "search", Query: "x", Sort: "rising", Limit: 10},
		{Operation: "search", Query: "x", Time: "decade", Limit: 10},
		{Operation: "search", Query: "x", After: "t1_abc", Limit: 10},
		{Operation: "search", Query: "x", After: "t3_ABC", Limit: 10},
		{Operation: "search", Query: "x", After: "t3_", Limit: 10},
		{Operation: "search", Query: "x", After: "t3_" + strings.Repeat("a", 33), Limit: 10},
		{Operation: "subreddit_listing", Subreddit: "golang", Sort: "new", Time: "week", Limit: 10},
		{Operation: "post_info", PostID: "abc", After: "t3_start"},
		{Operation: "post_info", PostID: "abc", Time: "week"},
		{Operation: "post_comments", PostID: "abc", Sort: "new", Limit: 10, After: "t3_start"},
		{Operation: "post_comments", PostID: "abc", Sort: "new", Limit: 10, Time: "day"},
	} {
		if validRedditPublicRequest(&invalid) {
			t.Fatalf("accepted invalid request %+v", invalid)
		}
	}

	searchReq := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Sort: "new", Time: "week", After: "t3_abc123", Limit: 2}
	c, l, plan := redditFixture(t, searchReq)
	baseTarget := "/search.json?limit=2&q=bitcoin&raw_json=1&sort=new&t=week"
	source := 0
	plan.Exchanges = append(plan.Exchanges, redditSpec{Operation: "search", Host: "www.reddit.com", Target: baseTarget, CursorFrom: &source})
	plan.MaxAttempts = 4
	l.RedditPayload, _ = json.Marshal(plan)
	var seen []string
	proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		seen = append(seen, req.URL.RequestURI())
		if len(seen) == 1 {
			return xResponse(req, 200, redditListing(`"t3_page2"`)), nil
		}
		return xResponse(req, 200, redditListing("null")), nil
	})
	if code := redditRun(c, l, proof); code != "" {
		t.Fatalf("paged search with sort/time/after failed: %s seen=%v", code, seen)
	}
	wantSeen := []string{
		"/search.json?after=t3_abc123&limit=2&q=bitcoin&raw_json=1&sort=new&t=week",
		"/search.json?after=t3_page2&limit=2&q=bitcoin&raw_json=1&sort=new&t=week",
	}
	if !reflect.DeepEqual(seen, wantSeen) {
		t.Fatalf("got %v want %v", seen, wantSeen)
	}

	if got := redditHTMLAlternatives(redditInitialTarget(searchReq), ""); !reflect.DeepEqual(got, []string{"/search/?cursor=t3_abc123&q=bitcoin&sort=new&t=week&type=posts"}) {
		t.Fatalf("search initial HTML alternative = %v", got)
	}

	subSearchReq := coordinator.RedditRequest{Operation: "subreddit_search", Subreddit: "golang", Query: "proof", Sort: "top", Time: "month", After: "t3_s0", Limit: 5}
	if got := redditHTMLAlternatives(redditInitialTarget(subSearchReq), ""); !reflect.DeepEqual(got, []string{"/r/golang/search/?cursor=t3_s0&q=proof&restrict_sr=on&sort=top&t=month&type=posts"}) {
		t.Fatalf("subreddit_search initial HTML alternative = %v", got)
	}

	listingReq := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", After: "t3_start", Limit: 2}
	encoded := url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("t3_start")))
	wantListingHTML := []string{fmt.Sprintf("/svc/shreddit/community-more-posts/new/?after=%s&feedLength=0&name=femfraglab&t=DAY", encoded)}
	if got := redditHTMLAlternatives(redditInitialTarget(listingReq), ""); !reflect.DeepEqual(got, wantListingHTML) {
		t.Fatalf("listing initial HTML alternative = %v want %v", got, wantListingHTML)
	}

	c, l, plan = redditFixture(t, listingReq)
	plan.Exchanges = append(plan.Exchanges, redditSpec{Operation: "subreddit_listing", Host: "www.reddit.com", Target: "/r/femfraglab/new.json?limit=2&raw_json=1", CursorFrom: &source})
	plan.MaxAttempts = 4
	l.RedditPayload, _ = json.Marshal(plan)
	seen = nil
	proof = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		seen = append(seen, req.URL.RequestURI())
		if len(seen) == 1 {
			return xResponse(req, 403, "blocked"), nil
		}
		if len(seen) == 2 {
			return xResponse(req, 200, `<faceplate-partial src="/svc/shreddit/community-more-posts/new/?after=dDNfcDE%3D&amp;name=femfraglab">`), nil
		}
		return xResponse(req, 200, redditListing("null")), nil
	})
	if code := redditRun(c, l, proof); code != "" || len(seen) != 3 {
		t.Fatalf("listing initial after HTML fallback failed: code=%q seen=%v", code, seen)
	}
	if seen[1] != wantListingHTML[0] {
		t.Fatalf("listing initial after HTML target = %q want %q", seen[1], wantListingHTML[0])
	}
}

func TestRedditCanonicalSubredditRedirect(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(fmt.Sprintf("listing_json_%d", status), func(t *testing.T) {
			req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 2}
			c, l, plan := redditFixture(t, req)
			source := 0
			plan.Exchanges = append(plan.Exchanges, redditSpec{Operation: "subreddit_listing", Host: "www.reddit.com", Target: redditInitialTarget(req), CursorFrom: &source})
			plan.MaxAttempts = 4
			l.RedditPayload, _ = json.Marshal(plan)
			var seen []string
			proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				seen = append(seen, r.URL.RequestURI())
				switch len(seen) {
				case 1:
					resp := xResponse(r, status, "")
					resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=2&raw_json=1")
					return resp, nil
				case 2:
					return xResponse(r, 200, redditListing(`"t3_p1"`)), nil
				case 3:
					return xResponse(r, 403, "blocked"), nil
				default:
					return xResponse(r, 200, `<html>posts</html>`), nil
				}
			})
			if code := redditRun(c, l, proof); code != "" {
				t.Fatalf("canonical redirect failed: %s seen=%v", code, seen)
			}
			encoded := url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("t3_p1")))
			want := []string{
				"/r/femfraglab/new.json?limit=2&raw_json=1",
				"/r/FemFragLab/new.json?limit=2&raw_json=1",
				"/r/FemFragLab/new.json?after=t3_p1&limit=2&raw_json=1",
				fmt.Sprintf("/svc/shreddit/community-more-posts/new/?after=%s&feedLength=0&name=FemFragLab&t=DAY", encoded),
			}
			if !reflect.DeepEqual(seen, want) {
				t.Fatalf("got %v want %v", seen, want)
			}
		})
	}

	t.Run("listing_html_302", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 2}
		c, l, plan := redditFixture(t, req)
		plan.MaxAttempts = 3
		l.RedditPayload, _ = json.Marshal(plan)
		var seen []string
		proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seen = append(seen, r.URL.RequestURI())
			switch len(seen) {
			case 1:
				return xResponse(r, 403, "blocked"), nil
			case 2:
				resp := xResponse(r, 302, "")
				resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new/")
				return resp, nil
			default:
				return xResponse(r, 200, `<html>posts</html>`), nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || len(seen) != 3 || seen[2] != "/r/FemFragLab/new/" {
			t.Fatalf("html canonical redirect failed: code=%q seen=%v", code, seen)
		}
	})

	t.Run("listing_json_302_then_403_html", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 2}
		c, l, plan := redditFixture(t, req)
		plan.MaxAttempts = 3
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				resp := xResponse(r, 302, "")
				resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=2&raw_json=1")
				return resp, nil
			case 2:
				return xResponse(r, 403, "blocked"), nil
			default:
				return xResponse(r, 200, `<html>posts</html>`), nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 3 {
			t.Fatalf("json 302 then 403 html failed: code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("subreddit_search_json_302", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "subreddit_search", Subreddit: "femfraglab", Query: "vanilla", Limit: 2}
		c, l, _ := redditFixture(t, req)
		var seen []string
		proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seen = append(seen, r.URL.RequestURI())
			if len(seen) == 1 {
				resp := xResponse(r, 302, "")
				resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/search.json?limit=2&q=vanilla&raw_json=1&restrict_sr=on")
				return resp, nil
			}
			return xResponse(r, 200, redditListing("null")), nil
		})
		if code := redditRun(c, l, proof); code != "" || len(seen) != 2 {
			t.Fatalf("subreddit_search redirect failed: code=%q seen=%v", code, seen)
		}
	})

	t.Run("rejected_redirects", func(t *testing.T) {
		cases := map[string]string{
			"cross_host":          "https://evil.example/r/FemFragLab/new.json?limit=2&raw_json=1",
			"login":               "https://www.reddit.com/login",
			"quarantine":          "https://www.reddit.com/r/FemFragLab/quarantine/",
			"different_subreddit": "https://www.reddit.com/r/other/new.json?limit=2&raw_json=1",
			"same_case":           "https://www.reddit.com/r/femfraglab/new.json?limit=2&raw_json=1",
			"changed_query":       "https://www.reddit.com/r/FemFragLab/new.json?limit=5&raw_json=1",
			"different_sort":      "https://www.reddit.com/r/FemFragLab/hot.json?limit=2&raw_json=1",
		}
		for name, location := range cases {
			t.Run(name, func(t *testing.T) {
				req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 2}
				c, l, _ := redditFixture(t, req)
				var calls atomic.Int32
				proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if calls.Add(1) > 1 {
						t.Fatalf("followed rejected redirect %s to %s", name, r.URL.String())
					}
					resp := xResponse(r, 302, "")
					resp.Header.Set("Location", location)
					return resp, nil
				})
				if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 1 {
					t.Fatalf("%s: code=%q calls=%d want invalid_lease and 1", name, code, calls.Load())
				}
			})
		}

		t.Run("double_redirect", func(t *testing.T) {
			req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 2}
			c, l, plan := redditFixture(t, req)
			plan.MaxAttempts = 3
			l.RedditPayload, _ = json.Marshal(plan)
			var calls atomic.Int32
			proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				n := calls.Add(1)
				if n > 2 {
					t.Fatalf("followed second redirect to %s", r.URL.String())
				}
				resp := xResponse(r, 302, "")
				if n == 1 {
					resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=2&raw_json=1")
				} else {
					resp.Header.Set("Location", "https://www.reddit.com/r/femfraglab/new.json?limit=2&raw_json=1")
				}
				return resp, nil
			})
			if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 2 {
				t.Fatalf("double redirect: code=%q calls=%d", code, calls.Load())
			}
		})

		t.Run("html_trailing_query", func(t *testing.T) {
			req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 2}
			c, l, plan := redditFixture(t, req)
			plan.MaxAttempts = 3
			l.RedditPayload, _ = json.Marshal(plan)
			var calls atomic.Int32
			proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				n := calls.Add(1)
				switch n {
				case 1:
					return xResponse(r, 403, "blocked"), nil
				case 2:
					resp := xResponse(r, 302, "")
					resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new/?")
					return resp, nil
				default:
					t.Fatalf("followed trailing query redirect to %s", r.URL.String())
					return nil, nil
				}
			})
			if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 2 {
				t.Fatalf("html trailing query redirect: code=%q calls=%d", code, calls.Load())
			}
			spec := redditSpec{Operation: "subreddit_listing", Host: "www.reddit.com", Target: redditInitialTarget(req)}
			if _, ok := redditCanonicalSubredditMatch(spec, "", "", "femfraglab", true, mustRequest(t, http.MethodGet, "https://www.reddit.com/r/FemFragLab/new/?")); ok {
				t.Fatal("accepted ForceQuery canonical redirect")
			}
		})
	})

	t.Run("redirect_retry_after_transient_error", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			maxAttempts int
			fail        func(*http.Request) (*http.Response, error)
			alwaysFail  bool
			wantCode    string
			wantCalls   int32
		}{
			{
				name:        "proxy_error_then_ok",
				maxAttempts: 3,
				fail: func(*http.Request) (*http.Response, error) {
					return nil, errors.New("reddit prover failed: egress proxy returned HTTP/1.1 502 Bad Gateway")
				},
				wantCalls: 4,
			},
			{
				name:        "status_502_then_ok",
				maxAttempts: 4,
				fail: func(r *http.Request) (*http.Response, error) {
					return xResponse(r, http.StatusBadGateway, "Bad Gateway"), nil
				},
				wantCalls: 4,
			},
			{
				name:        "status_502_exhausted",
				maxAttempts: 4,
				fail: func(r *http.Request) (*http.Response, error) {
					return xResponse(r, http.StatusBadGateway, "Bad Gateway"), nil
				},
				alwaysFail: true,
				wantCode:   "reddit_request_failed",
				wantCalls:  4,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 2}
				c, l, plan := redditFixture(t, req)
				plan.MaxAttempts = tc.maxAttempts
				l.RedditPayload, _ = json.Marshal(plan)
				var calls atomic.Int32
				proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					n := calls.Add(1)
					if n == 1 || n == 3 {
						resp := xResponse(r, 302, "")
						resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=2&raw_json=1")
						return resp, nil
					}
					if n == 2 || tc.alwaysFail {
						return tc.fail(r)
					}
					return xResponse(r, 200, redditListing("null")), nil
				})
				if code := redditRun(c, l, proof); code != tc.wantCode || calls.Load() != tc.wantCalls {
					t.Fatalf("%s: code=%q calls=%d want %q and %d", tc.name, code, calls.Load(), tc.wantCode, tc.wantCalls)
				}
			})
		}

		t.Run("comment_html_redirect_502_then_ok", func(t *testing.T) {
			req := coordinator.RedditRequest{Operation: "post_info", PostID: "abc"}
			c, l, plan := redditFixture(t, req)
			plan.MaxAttempts = 5
			l.RedditPayload, _ = json.Marshal(plan)
			var calls atomic.Int32
			proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch calls.Add(1) {
				case 1:
					return xResponse(r, 403, "blocked"), nil
				case 2, 4:
					resp := xResponse(r, 301, "")
					resp.Header.Set("Location", "https://www.reddit.com/r/golang/comments/abc/post/")
					return resp, nil
				case 3:
					return xResponse(r, http.StatusBadGateway, "Bad Gateway"), nil
				default:
					return xResponse(r, 200, redditHTMLPost()), nil
				}
			})
			if code := redditRun(c, l, proof); code != "" || calls.Load() != 5 {
				t.Fatalf("comment redirect 502 retry: code=%q calls=%d", code, calls.Load())
			}
		})
	})

	t.Run("community_more_posts_accepts_requested_or_canonical_name", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 2}
		spec := redditSpec{Operation: "subreddit_listing", Host: "www.reddit.com", Target: redditInitialTarget(req)}
		b := &redditBinding{specs: []redditSpec{spec}, canonicalSubreddit: "FemFragLab", triedHTML: true, cursors: map[int]string{0: "t3_p1"}}
		source := 0
		page1 := redditSpec{Operation: "subreddit_listing", Host: "www.reddit.com", Target: redditInitialTarget(req), CursorFrom: &source}
		encoded := url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("t3_p1")))
		for _, name := range []string{"femfraglab", "FemFragLab"} {
			r := mustRequest(t, http.MethodGet, fmt.Sprintf("https://www.reddit.com/svc/shreddit/community-more-posts/new/?after=%s&feedLength=0&name=%s&t=DAY", encoded, name))
			if !redditHTMLMatch(page1, b.cursors[0], b.canonicalSubreddit, r) {
				t.Fatalf("rejected name=%s", name)
			}
		}
		bad := mustRequest(t, http.MethodGet, fmt.Sprintf("https://www.reddit.com/svc/shreddit/community-more-posts/new/?after=%s&feedLength=0&name=other&t=DAY", encoded))
		if redditHTMLMatch(page1, b.cursors[0], b.canonicalSubreddit, bad) {
			t.Fatal("accepted unrelated name=")
		}
	})
}

func TestRedditListingNaturalExhaustion(t *testing.T) {
	for _, req := range []coordinator.RedditRequest{
		{Operation: "subreddit_listing", Subreddit: "smallsub", Sort: "new", Limit: 25},
		{Operation: "search", Query: "rareterm", Limit: 25},
		{Operation: "subreddit_search", Subreddit: "smallsub", Query: "rareterm", Limit: 25},
	} {
		t.Run(req.Operation, func(t *testing.T) {
			c, l, plan := redditFixture(t, req)
			for i := 1; i < 3; i++ {
				source := i - 1
				plan.Exchanges = append(plan.Exchanges, redditSpec{Operation: req.Operation, Host: "www.reddit.com", Target: redditInitialTarget(req), CursorFrom: &source})
			}
			plan.MaxAttempts = 6
			l.RedditPayload, _ = json.Marshal(plan)
			var calls atomic.Int32
			proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if calls.Add(1) == 1 {
					return xResponse(r, 200, redditListing(`"t3_p1"`)), nil
				}
				return xResponse(r, 200, redditListing("null")), nil
			})
			if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 {
				t.Fatalf("natural exhaustion failed: code=%q calls=%d want empty and 2", code, calls.Load())
			}
		})
	}

	t.Run("page_0_exhaustion", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "tinypage", Sort: "new", Limit: 25}
		c, l, plan := redditFixture(t, req)
		source := 0
		plan.Exchanges = append(plan.Exchanges, redditSpec{Operation: req.Operation, Host: "www.reddit.com", Target: redditInitialTarget(req), CursorFrom: &source})
		plan.MaxAttempts = 4
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			return xResponse(r, 200, redditListing(`""`)), nil
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 1 {
			t.Fatalf("page 0 exhaustion failed: code=%q calls=%d", code, calls.Load())
		}
	})
}

func TestRedditHTMLFallbackAndProxy502Classification(t *testing.T) {
	t.Run("post_info_json_403_falls_back_to_canonical_html", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "post_info", PostID: "abc"}
		c, l, plan := redditFixture(t, request)
		plan.MaxAttempts = 3
		l.RedditPayload, _ = json.Marshal(plan)
		var paths []string
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			paths = append(paths, req.URL.RequestURI())
			switch req.URL.Path {
			case "/api/info":
				return xResponse(req, 403, "Blocked"), nil
			case "/comments/abc/":
				res := xResponse(req, 301, "")
				res.Header.Set("Location", "https://www.reddit.com/r/golang/comments/abc/post/")
				return res, nil
			case "/r/golang/comments/abc/post/":
				return xResponse(req, 200, redditHTMLPost()), nil
			default:
				t.Fatalf("unexpected path %s", req.URL.Path)
				return nil, nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || len(paths) != 3 {
			t.Fatalf("code=%q paths=%v", code, paths)
		}
	})

	t.Run("proxy_502_exhausted_reports_reddit_request_failed_without_spending_verifier_budget", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 25}
		c, l, _ := redditFixture(t, request)
		var calls atomic.Int32
		proof := roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return nil, errors.New("reddit prover failed: egress proxy returned HTTP/1.1 502 Bad Gateway")
		})
		if code := redditRun(c, l, proof); code != "reddit_request_failed" || calls.Load() != 3 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("deduplicate_reddit_cookies_collapses_rotated_cookiejar_duplicates", func(t *testing.T) {
		h := http.Header{}
		h.Add("Cookie", "token_v2=tok; reddit_session=sess; session_tracker=old_tracker; edgebucket=pub")
		h.Add("Cookie", "session_tracker=new_tracker; loid=new_loid")
		deduplicateRedditCookies(h)
		if got := h.Values("Cookie"); len(got) != 1 || got[0] != "token_v2=tok; reddit_session=sess; session_tracker=new_tracker; edgebucket=pub; loid=new_loid" {
			t.Fatalf("deduplicated Cookie = %q", got)
		}
	})
}
