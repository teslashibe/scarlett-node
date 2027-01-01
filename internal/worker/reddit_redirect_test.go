package worker

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/teslashibe/scarlett-node/internal/coordinator"
)

func redditPagedFixture(t *testing.T, request coordinator.RedditRequest, pages int) (coordinator.Lease, redditPlan) {
	t.Helper()
	_, l, plan := redditFixture(t, request)
	base := redditStripCursor(redditInitialTarget(request))
	for i := 1; i < pages; i++ {
		source := i - 1
		plan.Exchanges = append(plan.Exchanges, redditSpec{Operation: request.Operation, Host: "www.reddit.com", Target: base, CursorFrom: &source})
	}
	plan.MaxAttempts = 3 * len(plan.Exchanges)
	l.RedditPayload, _ = json.Marshal(plan)
	return l, plan
}

func TestRedditSearchSortTimeAndInitialAfter(t *testing.T) {
	t.Run("search_sort_time_and_initial_after_chain", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Sort: "new", Time: "week", Limit: 25, After: "t3_seed1"}
		c, _, _ := redditFixture(t, req)
		l, plan := redditPagedFixture(t, req, 3)
		wantInitial := "/search.json?after=t3_seed1&limit=25&q=bitcoin&raw_json=1&sort=new&t=week"
		wantBase := "/search.json?limit=25&q=bitcoin&raw_json=1&sort=new&t=week"
		if plan.Exchanges[0].Target != wantInitial || plan.Exchanges[1].Target != wantBase || plan.Exchanges[2].Target != wantBase {
			t.Fatalf("unexpected targets: %+v", plan.Exchanges)
		}
		if alts := redditHTMLAlternatives(wantInitial, ""); len(alts) != 1 || alts[0] != "/search/?cursor=t3_seed1&q=bitcoin&sort=new&t=week&type=posts" {
			t.Fatalf("unexpected HTML alternatives: %v", alts)
		}
		var calls atomic.Int32
		proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			n := calls.Add(1)
			switch n {
			case 1:
				if r.URL.RequestURI() != wantInitial {
					t.Errorf("page 0 got %s want %s", r.URL.RequestURI(), wantInitial)
				}
				return xResponse(r, 200, redditListing(`"t3_p1"`)), nil
			case 2:
				if r.URL.Query().Get("after") != "t3_p1" || r.URL.Query().Get("sort") != "new" || r.URL.Query().Get("t") != "week" {
					t.Errorf("page 1 got %s", r.URL.RequestURI())
				}
				return xResponse(r, 200, redditListing(`"t3_p2"`)), nil
			default:
				if r.URL.Query().Get("after") != "t3_p2" {
					t.Errorf("page 2 got %s", r.URL.RequestURI())
				}
				return xResponse(r, 200, redditListing("null")), nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 3 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}

		bad := plan
		bad.Exchanges = append([]redditSpec(nil), plan.Exchanges...)
		bad.Exchanges[1].Target = wantInitial
		l.RedditPayload, _ = json.Marshal(bad)
		if _, _, code := validateRedditLease(c, l); code != "invalid_lease" {
			t.Fatalf("expected invalid_lease when page 1 retains initial after, got %q", code)
		}
	})

	t.Run("search_initial_after_html_fallback", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "subreddit_search", Subreddit: "golang", Query: "proof", Sort: "top", Time: "month", Limit: 10, After: "t3_abc9"}
		c, _, _ := redditFixture(t, req)
		l, _ := redditPagedFixture(t, req, 1)
		var uris []string
		proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			uris = append(uris, r.URL.RequestURI())
			if len(uris) == 1 {
				return xResponse(r, 403, "forbidden"), nil
			}
			return xResponse(r, 200, "<html>results</html>"), nil
		})
		if code := redditRun(c, l, proof); code != "" || len(uris) != 2 {
			t.Fatalf("code=%q uris=%v", code, uris)
		}
		if uris[1] != "/r/golang/search/?cursor=t3_abc9&q=proof&restrict_sr=on&sort=top&t=month&type=posts" {
			t.Fatalf("unexpected fallback URI %s", uris[1])
		}
	})

	t.Run("listing_initial_after_html_fallback", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "golang", Sort: "new", Limit: 25, After: "t3_xyz0"}
		c, _, _ := redditFixture(t, req)
		l, plan := redditPagedFixture(t, req, 2)
		wantMore := "/svc/shreddit/community-more-posts/new/?after=dDNfeHl6MA%3D%3D&feedLength=0&name=golang&t=DAY"
		if alts := redditHTMLAlternatives(plan.Exchanges[0].Target, ""); len(alts) != 1 || alts[0] != wantMore {
			t.Fatalf("unexpected listing HTML fallback %v", alts)
		}
		var uris []string
		proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			uris = append(uris, r.URL.RequestURI())
			switch len(uris) {
			case 1:
				return xResponse(r, 403, "forbidden"), nil
			case 2:
				return xResponse(r, 200, `<faceplate-partial src="/svc/shreddit/community-more-posts/new/?after=`+base64.StdEncoding.EncodeToString([]byte("t3_next"))+`&amp;name=golang">`), nil
			default:
				return xResponse(r, 200, redditListing("null")), nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || len(uris) != 3 {
			t.Fatalf("code=%q uris=%v", code, uris)
		}
		if uris[1] != wantMore || uris[2] != "/r/golang/new.json?after=t3_next&limit=25&raw_json=1" {
			t.Fatalf("unexpected URIs %v", uris)
		}
	})

	t.Run("omitted_fields_keep_byte_identical_json_and_targets", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 25}
		raw, err := json.Marshal(req)
		if err != nil || string(raw) != `{"operation":"search","query":"bitcoin","limit":25}` {
			t.Fatalf("unexpected json %q err=%v", string(raw), err)
		}
		if got := redditInitialTarget(req); got != "/search.json?limit=25&q=bitcoin&raw_json=1" {
			t.Fatalf("unexpected target %s", got)
		}
	})

	t.Run("rejects_invalid_sort_time_and_after", func(t *testing.T) {
		invalid := []coordinator.RedditRequest{
			{Operation: "search", Query: "bitcoin", Sort: "rising", Limit: 10},
			{Operation: "search", Query: "bitcoin", Time: "decade", Limit: 10},
			{Operation: "subreddit_listing", Subreddit: "golang", Sort: "new", Time: "week", Limit: 10},
			{Operation: "search", Query: "bitcoin", After: "t1_abc", Limit: 10},
			{Operation: "search", Query: "bitcoin", After: "t3_ABC", Limit: 10},
			{Operation: "search", Query: "bitcoin", After: "t3_", Limit: 10},
			{Operation: "search", Query: "bitcoin", After: "t3_" + strings.Repeat("a", 33), Limit: 10},
			{Operation: "post_info", PostID: "abc", After: "t3_def"},
			{Operation: "post_comments", PostID: "abc", Sort: "old", Limit: 5, After: "t3_def"},
		}
		for _, req := range invalid {
			c, l, _ := redditFixture(t, req)
			var calls atomic.Int32
			proof := roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls.Add(1)
				return nil, errors.New("must not call")
			})
			if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 0 {
				t.Fatalf("req=%+v code=%q calls=%d", req, code, calls.Load())
			}
		}
	})
}

func TestRedditCanonicalSubredditRedirect(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run("listing_json_"+http.StatusText(status), func(t *testing.T) {
			req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
			c, _, _ := redditFixture(t, req)
			l, _ := redditPagedFixture(t, req, 2)
			var uris []string
			proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				uris = append(uris, r.URL.RequestURI())
				switch len(uris) {
				case 1:
					resp := xResponse(r, status, "")
					resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
					return resp, nil
				case 2:
					return xResponse(r, 200, redditListing(`"t3_next"`)), nil
				case 3:
					return xResponse(r, 403, "forbidden"), nil
				default:
					return xResponse(r, 200, "<html>posts</html>"), nil
				}
			})
			if code := redditRun(c, l, proof); code != "" || len(uris) != 4 {
				t.Fatalf("code=%q uris=%v", code, uris)
			}
			if uris[1] != "/r/FemFragLab/new.json?limit=25&raw_json=1" ||
				uris[2] != "/r/FemFragLab/new.json?after=t3_next&limit=25&raw_json=1" ||
				uris[3] != "/svc/shreddit/community-more-posts/new/?after=dDNfbmV4dA%3D%3D&feedLength=0&name=FemFragLab&t=DAY" {
				t.Fatalf("unexpected URIs %v", uris)
			}
		})
	}

	t.Run("listing_html_302_and_canonical_page_two", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
		c, _, _ := redditFixture(t, req)
		l, _ := redditPagedFixture(t, req, 2)
		var uris []string
		proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			uris = append(uris, r.URL.RequestURI())
			switch len(uris) {
			case 1:
				return xResponse(r, 403, "forbidden"), nil
			case 2:
				resp := xResponse(r, 302, "")
				resp.Header.Set("Location", "/r/FemFragLab/new/")
				return resp, nil
			case 3:
				return xResponse(r, 200, `<faceplate-partial src="/svc/shreddit/community-more-posts/new/?after=dDNfbmV4dA%3D%3D&amp;name=FemFragLab">`), nil
			case 4:
				return xResponse(r, 403, "forbidden"), nil
			default:
				return xResponse(r, 200, "<html>page2</html>"), nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || len(uris) != 5 {
			t.Fatalf("code=%q uris=%v", code, uris)
		}
		if uris[2] != "/r/FemFragLab/new/" || uris[4] != "/svc/shreddit/community-more-posts/new/?after=dDNfbmV4dA%3D%3D&feedLength=0&name=FemFragLab&t=DAY" {
			t.Fatalf("unexpected URIs %v", uris)
		}
	})

	t.Run("json_redirect_then_403_falls_back_to_html", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "subreddit_search", Subreddit: "femfraglab", Query: "vanilla", Sort: "new", Time: "week", Limit: 25}
		c, _, _ := redditFixture(t, req)
		l, _ := redditPagedFixture(t, req, 1)
		var uris []string
		proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			uris = append(uris, r.URL.RequestURI())
			switch len(uris) {
			case 1:
				resp := xResponse(r, 302, "")
				resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/search.json?limit=25&q=vanilla&raw_json=1&restrict_sr=on&sort=new&t=week")
				return resp, nil
			case 2:
				return xResponse(r, 403, "forbidden"), nil
			default:
				return xResponse(r, 200, "<html>search</html>"), nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || len(uris) != 3 {
			t.Fatalf("code=%q uris=%v", code, uris)
		}
	})

	t.Run("subreddit_search_html_redirect", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "subreddit_search", Subreddit: "femfraglab", Query: "vanilla", Limit: 25}
		c, _, _ := redditFixture(t, req)
		l, _ := redditPagedFixture(t, req, 1)
		var uris []string
		proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			uris = append(uris, r.URL.RequestURI())
			switch len(uris) {
			case 1:
				return xResponse(r, 403, "forbidden"), nil
			case 2:
				resp := xResponse(r, 302, "")
				resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/search/?q=vanilla&restrict_sr=on&type=posts")
				return resp, nil
			default:
				return xResponse(r, 200, "<html>search</html>"), nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || len(uris) != 3 {
			t.Fatalf("code=%q uris=%v", code, uris)
		}
	})

	t.Run("rejects_unsafe_and_second_redirects", func(t *testing.T) {
		cases := map[string]string{
			"cross_host":        "https://evil.example/r/FemFragLab/new.json?limit=25&raw_json=1",
			"downgrade_http":    "http://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1",
			"login":             "https://www.reddit.com/login/",
			"quarantine":        "https://www.reddit.com/r/femfraglab/quarantine/",
			"other_subreddit":   "https://www.reddit.com/r/other/new.json?limit=25&raw_json=1",
			"different_query":   "https://www.reddit.com/r/FemFragLab/new.json?limit=50&raw_json=1",
			"same_case":         "https://www.reddit.com/r/femfraglab/new.json?limit=25&raw_json=1",
			"with_fragment":     "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1#top",
			"different_listing": "https://www.reddit.com/r/FemFragLab/hot.json?limit=25&raw_json=1",
		}
		for name, location := range cases {
			t.Run(name, func(t *testing.T) {
				req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
				c, _, _ := redditFixture(t, req)
				l, _ := redditPagedFixture(t, req, 1)
				var calls atomic.Int32
				proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					calls.Add(1)
					resp := xResponse(r, 302, "")
					resp.Header.Set("Location", location)
					return resp, nil
				})
				if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 1 {
					t.Fatalf("code=%q calls=%d", code, calls.Load())
				}
			})
		}

		t.Run("second_redirect_blocked", func(t *testing.T) {
			req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
			c, _, _ := redditFixture(t, req)
			l, _ := redditPagedFixture(t, req, 1)
			var calls atomic.Int32
			proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				n := calls.Add(1)
				resp := xResponse(r, 302, "")
				if n == 1 {
					resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
				} else {
					resp.Header.Set("Location", "https://www.reddit.com/r/FEMFRAGLAB/new.json?limit=25&raw_json=1")
				}
				return resp, nil
			})
			if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 2 {
				t.Fatalf("code=%q calls=%d", code, calls.Load())
			}
		})

		t.Run("trailing_empty_query_blocked", func(t *testing.T) {
			req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
			c, _, _ := redditFixture(t, req)
			l, _ := redditPagedFixture(t, req, 1)
			var calls atomic.Int32
			proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if calls.Add(1) == 1 {
					return xResponse(r, 403, "forbidden"), nil
				}
				resp := xResponse(r, 302, "")
				resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new/?")
				return resp, nil
			})
			if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 2 {
				t.Fatalf("code=%q calls=%d", code, calls.Load())
			}
		})

		t.Run("sitewide_search_redirect_blocked", func(t *testing.T) {
			req := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 25}
			c, _, _ := redditFixture(t, req)
			l, _ := redditPagedFixture(t, req, 1)
			var calls atomic.Int32
			proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				resp := xResponse(r, 302, "")
				resp.Header.Set("Location", "https://www.reddit.com/search.json?limit=25&q=bitcoin&raw_json=1")
				return resp, nil
			})
			if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 1 {
				t.Fatalf("code=%q calls=%d", code, calls.Load())
			}
		})
	})

	t.Run("page_two_accepts_requested_or_canonical_name", func(t *testing.T) {
		spec := redditSpec{Operation: "subreddit_listing", Host: "www.reddit.com", Target: "/r/femfraglab/new.json?limit=25&raw_json=1"}
		r1, _ := http.NewRequest(http.MethodGet, "https://www.reddit.com/svc/shreddit/community-more-posts/new/?after=dDNfbmV4dA%3D%3D&feedLength=0&name=femfraglab&t=DAY", nil)
		r2, _ := http.NewRequest(http.MethodGet, "https://www.reddit.com/svc/shreddit/community-more-posts/new/?after=dDNfbmV4dA%3D%3D&feedLength=0&name=FemFragLab&t=DAY", nil)
		r3, _ := http.NewRequest(http.MethodGet, "https://www.reddit.com/svc/shreddit/community-more-posts/new/?after=dDNfbmV4dA%3D%3D&feedLength=0&name=other&t=DAY", nil)
		if !redditHTMLMatch(spec, "t3_next", "FemFragLab", r1) || !redditHTMLMatch(spec, "t3_next", "FemFragLab", r2) || redditHTMLMatch(spec, "t3_next", "FemFragLab", r3) {
			t.Fatal("community-more-posts name matching failed")
		}
	})
}

func TestRedditListingNaturalExhaustion(t *testing.T) {
	t.Run("page_zero_empty_after", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "golang", Sort: "new", Limit: 25}
		c, _, _ := redditFixture(t, req)
		var served bool
		c.ObserveRedditRead = func(op string, status int, ok bool) {
			served = ok && op == "subreddit_listing" && status == 200
		}
		l, _ := redditPagedFixture(t, req, 3)
		var calls atomic.Int32
		proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			return xResponse(r, 200, redditListing("null")), nil
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 1 || !served {
			t.Fatalf("code=%q calls=%d served=%v", code, calls.Load(), served)
		}
	})

	t.Run("middle_page_empty_after", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "golang", Sort: "new", Limit: 25}
		c, _, _ := redditFixture(t, req)
		l, _ := redditPagedFixture(t, req, 3)
		var calls atomic.Int32
		proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if calls.Add(1) == 1 {
				return xResponse(r, 200, redditListing(`"t3_p1"`)), nil
			}
			return xResponse(r, 200, redditListing(`""`)), nil
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("html_search_no_cursor_completes", func(t *testing.T) {
		req := coordinator.RedditRequest{Operation: "subreddit_search", Subreddit: "golang", Query: "proof", Limit: 10}
		c, _, _ := redditFixture(t, req)
		l, _ := redditPagedFixture(t, req, 2)
		var calls atomic.Int32
		proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if calls.Add(1) == 1 {
				return xResponse(r, 403, "forbidden"), nil
			}
			return xResponse(r, 200, "<html>no more posts</html>"), nil
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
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

	t.Run("redirect_transient_failures_retry_within_budget", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			maxAttempt int
			proxyErr   bool
			wantCode   string
			wantCalls  int
		}{
			{"subreddit_proxy_502_retry", 3, true, "", 4},
			{"subreddit_http_502_retry_succeeds", 4, false, "", 4},
			{"subreddit_http_502_retry_exhausts_budget", 3, false, "reddit_request_failed", 3},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
				c, _, _ := redditFixture(t, req)
				l, plan := redditPagedFixture(t, req, 1)
				plan.MaxAttempts = tc.maxAttempt
				l.RedditPayload, _ = json.Marshal(plan)
				var uris []string
				proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					uris = append(uris, r.URL.RequestURI())
					switch len(uris) {
					case 1, 3:
						resp := xResponse(r, http.StatusFound, "")
						resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
						return resp, nil
					case 2:
						if tc.proxyErr {
							return nil, errors.New("reddit prover failed: egress proxy returned HTTP/1.1 502 Bad Gateway")
						}
						return xResponse(r, http.StatusBadGateway, "Bad Gateway"), nil
					default:
						return xResponse(r, http.StatusOK, redditListing("null")), nil
					}
				})
				if code := redditRun(c, l, proof); code != tc.wantCode || len(uris) != tc.wantCalls {
					t.Fatalf("code=%q uris=%v want=%q/%d", code, uris, tc.wantCode, tc.wantCalls)
				}
				want := []string{
					"/r/femfraglab/new.json?limit=25&raw_json=1",
					"/r/FemFragLab/new.json?limit=25&raw_json=1",
					"/r/femfraglab/new.json?limit=25&raw_json=1",
					"/r/FemFragLab/new.json?limit=25&raw_json=1",
				}
				for i := 0; i < tc.wantCalls; i++ {
					if uris[i] != want[i] {
						t.Fatalf("uris=%v want=%v", uris, want[:tc.wantCalls])
					}
				}
			})
		}

		for _, tc := range []struct {
			name       string
			maxAttempt int
			proxyErr   bool
		}{
			{"comment_proxy_502_retry", 4, true},
			{"comment_http_502_retry", 5, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				request := coordinator.RedditRequest{Operation: "post_info", PostID: "abc"}
				c, l, plan := redditFixture(t, request)
				plan.MaxAttempts = tc.maxAttempt
				l.RedditPayload, _ = json.Marshal(plan)
				var calls atomic.Int32
				proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					switch calls.Add(1) {
					case 1:
						return xResponse(r, http.StatusForbidden, "Blocked"), nil
					case 2, 4:
						resp := xResponse(r, http.StatusMovedPermanently, "")
						resp.Header.Set("Location", "https://www.reddit.com/r/golang/comments/abc/post/")
						return resp, nil
					case 3:
						if tc.proxyErr {
							return nil, errors.New("reddit prover failed: egress proxy returned HTTP/1.1 502 Bad Gateway")
						}
						return xResponse(r, http.StatusBadGateway, "Bad Gateway"), nil
					default:
						return xResponse(r, http.StatusOK, redditHTMLPost()), nil
					}
				})
				if code := redditRun(c, l, proof); code != "" || calls.Load() != 5 {
					t.Fatalf("code=%q calls=%d", code, calls.Load())
				}
			})
		}

		t.Run("second_redirect_after_502_retry_still_blocked", func(t *testing.T) {
			req := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
			c, _, _ := redditFixture(t, req)
			l, plan := redditPagedFixture(t, req, 1)
			plan.MaxAttempts = 6
			l.RedditPayload, _ = json.Marshal(plan)
			var calls atomic.Int32
			proof := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch calls.Add(1) {
				case 1, 3:
					resp := xResponse(r, http.StatusFound, "")
					resp.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
					return resp, nil
				case 2:
					return xResponse(r, http.StatusBadGateway, "Bad Gateway"), nil
				default:
					resp := xResponse(r, http.StatusFound, "")
					resp.Header.Set("Location", "https://www.reddit.com/r/FEMFRAGLAB/new.json?limit=25&raw_json=1")
					return resp, nil
				}
			})
			if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 4 {
				t.Fatalf("code=%q calls=%d", code, calls.Load())
			}
		})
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
