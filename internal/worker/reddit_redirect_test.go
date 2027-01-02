package worker

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/teslashibe/scarlett-node/internal/coordinator"
)

func TestRedditSearchSortTimeAndInitialAfter(t *testing.T) {
	t.Run("search_encodes_sort_time_and_initial_after_and_strips_on_later_pages", func(t *testing.T) {
		request := coordinator.RedditRequest{
			Operation: "search",
			Query:     "bitcoin",
			Sort:      "new",
			Time:      "week",
			After:     "t3_seed0",
			Limit:     25,
		}
		c, l, _ := redditFixture(t, request)
		initial := "/search.json?after=t3_seed0&limit=25&q=bitcoin&raw_json=1&sort=new&t=week"
		base := "/search.json?limit=25&q=bitcoin&raw_json=1&sort=new&t=week"
		source := 0
		plan := redditPlan{
			Type:        "reddit.read",
			MaxAttempts: 4,
			Exchanges: []redditSpec{
				{Operation: "search", Host: "www.reddit.com", Target: initial},
				{Operation: "search", Host: "www.reddit.com", Target: base, CursorFrom: &source},
			},
		}
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				if req.URL.RequestURI() != initial {
					t.Errorf("page 0 target = %s, want %s", req.URL.RequestURI(), initial)
				}
				return xResponse(req, 200, redditListing(`"t3_page1"`)), nil
			case 2:
				want := "/search.json?after=t3_page1&limit=25&q=bitcoin&raw_json=1&sort=new&t=week"
				if req.URL.RequestURI() != want {
					t.Errorf("page 1 target = %s, want %s", req.URL.RequestURI(), want)
				}
				return xResponse(req, 200, redditListing("null")), nil
			default:
				t.Error("unexpected extra call")
				return nil, errors.New("extra")
			}
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("subreddit_search_and_listing_initial_after_html_alternatives", func(t *testing.T) {
		searchReq := coordinator.RedditRequest{
			Operation: "subreddit_search",
			Subreddit: "golang",
			Query:     "proof",
			Sort:      "top",
			Time:      "month",
			After:     "t3_abc123",
			Limit:     10,
		}
		searchTarget := redditInitialTarget(searchReq)
		wantSearchTarget := "/r/golang/search.json?after=t3_abc123&limit=10&q=proof&raw_json=1&restrict_sr=on&sort=top&t=month"
		if searchTarget != wantSearchTarget {
			t.Fatalf("searchTarget=%q want %q", searchTarget, wantSearchTarget)
		}
		c, l, plan := redditFixture(t, searchReq)
		plan.MaxAttempts = 2
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if calls.Add(1) == 1 {
				return xResponse(req, 403, "forbidden"), nil
			}
			wantHTML := "/r/golang/search/?cursor=t3_abc123&q=proof&restrict_sr=on&sort=top&t=month&type=posts"
			if req.URL.RequestURI() != wantHTML {
				t.Errorf("search HTML target = %s, want %s", req.URL.RequestURI(), wantHTML)
			}
			return xResponse(req, 200, `<html>results</html>`), nil
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 {
			t.Fatalf("subreddit_search HTML fallback code=%q calls=%d", code, calls.Load())
		}

		listingReq := coordinator.RedditRequest{
			Operation: "subreddit_listing",
			Subreddit: "golang",
			Sort:      "new",
			After:     "t3_abc123",
			Limit:     10,
		}
		listingTarget := redditInitialTarget(listingReq)
		wantListingTarget := "/r/golang/new.json?after=t3_abc123&limit=10&raw_json=1"
		if listingTarget != wantListingTarget {
			t.Fatalf("listingTarget=%q want %q", listingTarget, wantListingTarget)
		}
		c, l, plan = redditFixture(t, listingReq)
		l.RedditPayload, _ = json.Marshal(plan)
		calls.Store(0)
		wantMore := "/svc/shreddit/community-more-posts/new/?" + url.Values{
			"after":      {base64.StdEncoding.EncodeToString([]byte("t3_abc123"))},
			"feedLength": {"0"},
			"name":       {"golang"},
			"t":          {"DAY"},
		}.Encode()
		proof = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if calls.Add(1) == 1 {
				return xResponse(req, 403, "forbidden"), nil
			}
			if req.URL.RequestURI() != wantMore {
				t.Errorf("listing HTML target = %s, want %s", req.URL.RequestURI(), wantMore)
			}
			return xResponse(req, 200, `<html>posts</html>`), nil
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 {
			t.Fatalf("subreddit_listing HTML fallback code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("omitted_fields_keep_byte_identical_targets_and_reject_invalid_values", func(t *testing.T) {
		for _, tc := range []struct {
			req  coordinator.RedditRequest
			want string
		}{
			{coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 25}, "/search.json?limit=25&q=bitcoin&raw_json=1"},
			{coordinator.RedditRequest{Operation: "subreddit_search", Subreddit: "golang", Query: "bitcoin", Limit: 25}, "/r/golang/search.json?limit=25&q=bitcoin&raw_json=1&restrict_sr=on"},
			{coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "golang", Sort: "hot", Limit: 25}, "/r/golang/hot.json?limit=25&raw_json=1"},
		} {
			if got := redditInitialTarget(tc.req); got != tc.want {
				t.Errorf("%s target=%q want %q", tc.req.Operation, got, tc.want)
			}
		}
		for _, bad := range []coordinator.RedditRequest{
			{Operation: "search", Query: "bitcoin", Sort: "invalid", Limit: 10},
			{Operation: "search", Query: "bitcoin", Time: "decade", Limit: 10},
			{Operation: "search", Query: "bitcoin", After: "t1_abc", Limit: 10},
			{Operation: "search", Query: "bitcoin", After: "t3_UPPER", Limit: 10},
			{Operation: "search", Query: "bitcoin", After: "t3_", Limit: 10},
			{Operation: "search", Query: "bitcoin", After: "t3_123456789012345678901234567890123", Limit: 10},
			{Operation: "subreddit_listing", Subreddit: "golang", Sort: "new", Time: "week", Limit: 10},
			{Operation: "post_info", PostID: "abc", After: "t3_abc"},
			{Operation: "post_comments", PostID: "abc", Sort: "new", Limit: 10, Time: "day"},
			{Operation: "post_comments", PostID: "abc", Sort: "new", Limit: 10, After: "t3_abc"},
		} {
			if validRedditPublicRequest(&bad) {
				t.Errorf("expected invalid request to be rejected: %+v", bad)
			}
		}
		for _, sort := range []string{"", "relevance", "hot", "top", "new", "comments"} {
			for _, window := range []string{"", "hour", "day", "week", "month", "year", "all"} {
				req := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Sort: sort, Time: window, Limit: 10}
				if !validRedditPublicRequest(&req) {
					t.Errorf("expected valid search sort=%q time=%q", sort, window)
				}
			}
		}
	})

	t.Run("rejects_mismatched_plan_when_initial_after_not_stripped", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", After: "t3_seed0", Limit: 10}
		initial := redditInitialTarget(request)
		source := 0
		badPlan := redditPlan{
			Type:        "reddit.read",
			MaxAttempts: 4,
			Exchanges: []redditSpec{
				{Operation: "search", Host: "www.reddit.com", Target: initial},
				{Operation: "search", Host: "www.reddit.com", Target: initial, CursorFrom: &source},
			},
		}
		if _, ok := normalizeRedditPlan(request, badPlan); ok {
			t.Fatal("expected plan keeping initial after on page 1 to be rejected")
		}
	})
}

func TestRedditCanonicalSubredditRedirect(t *testing.T) {
	for _, status := range []int{301, 302, 307, 308} {
		t.Run(fmt.Sprintf("listing_html_%d_and_page1_canonical_name", status), func(t *testing.T) {
			request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
			c, l, plan := redditFixture(t, request)
			source := 0
			plan.Exchanges = append(plan.Exchanges, redditSpec{Operation: request.Operation, Host: "www.reddit.com", Target: redditInitialTarget(request), CursorFrom: &source})
			plan.MaxAttempts = 6
			l.RedditPayload, _ = json.Marshal(plan)
			var calls atomic.Int32
			proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch calls.Add(1) {
				case 1:
					return xResponse(req, 403, "forbidden"), nil
				case 2:
					if req.URL.RequestURI() != "/r/femfraglab/new/" {
						t.Errorf("got %s", req.URL.RequestURI())
					}
					res := xResponse(req, status, "")
					res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new/")
					return res, nil
				case 3:
					if req.URL.RequestURI() != "/r/FemFragLab/new/" {
						t.Errorf("got canonical %s", req.URL.RequestURI())
					}
					return xResponse(req, 200, `<faceplate-partial src="/svc/shreddit/community-more-posts/new/?after=dDNfcDE%3D&amp;name=FemFragLab">`), nil
				case 4:
					want := "/r/FemFragLab/new.json?after=t3_p1&limit=25&raw_json=1"
					if req.URL.RequestURI() != want {
						t.Errorf("page 1 JSON = %s, want %s", req.URL.RequestURI(), want)
					}
					return xResponse(req, 403, "forbidden"), nil
				case 5:
					want := "/svc/shreddit/community-more-posts/new/?" + url.Values{
						"after":      {base64.StdEncoding.EncodeToString([]byte("t3_p1"))},
						"feedLength": {"0"},
						"name":       {"FemFragLab"},
						"t":          {"DAY"},
					}.Encode()
					if req.URL.RequestURI() != want {
						t.Errorf("page 1 HTML = %s, want %s", req.URL.RequestURI(), want)
					}
					return xResponse(req, 200, `<html>page 1</html>`), nil
				default:
					t.Errorf("unexpected call %s", req.URL.RequestURI())
					return nil, errors.New("extra")
				}
			})
			if code := redditRun(c, l, proof); code != "" || calls.Load() != 5 {
				t.Fatalf("code=%q calls=%d", code, calls.Load())
			}
		})
	}

	t.Run("listing_json_302_canonical_case", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
		c, l, plan := redditFixture(t, request)
		plan.MaxAttempts = 3
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				res := xResponse(req, 302, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
				return res, nil
			case 2:
				if req.URL.RequestURI() != "/r/FemFragLab/new.json?limit=25&raw_json=1" {
					t.Errorf("got %s", req.URL.RequestURI())
				}
				return xResponse(req, 200, redditListing("null")), nil
			default:
				return nil, errors.New("extra")
			}
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("subreddit_search_302_canonical_case", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "subreddit_search", Subreddit: "femfraglab", Query: "vanilla", Sort: "new", Time: "week", Limit: 10}
		c, l, plan := redditFixture(t, request)
		plan.MaxAttempts = 3
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				res := xResponse(req, 302, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/search.json?limit=10&q=vanilla&raw_json=1&restrict_sr=on&sort=new&t=week")
				return res, nil
			case 2:
				return xResponse(req, 200, redditListing("null")), nil
			default:
				return nil, errors.New("extra")
			}
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	for name, location := range map[string]string{
		"cross_host":          "https://old.reddit.com/r/FemFragLab/new/",
		"downgrade_http":      "http://www.reddit.com/r/FemFragLab/new/",
		"login":               "https://www.reddit.com/login/?dest=%2Fr%2Ffemfraglab%2Fnew%2F",
		"quarantine":          "https://www.reddit.com/r/FemFragLab/about/quarantine/",
		"different_subreddit": "https://www.reddit.com/r/other/new/",
		"different_query":     "https://www.reddit.com/r/FemFragLab/new/?foo=bar",
		"same_case_loop":      "https://www.reddit.com/r/femfraglab/new/",
	} {
		t.Run("rejects_"+name, func(t *testing.T) {
			request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
			c, l, plan := redditFixture(t, request)
			plan.MaxAttempts = 3
			l.RedditPayload, _ = json.Marshal(plan)
			var calls atomic.Int32
			proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch calls.Add(1) {
				case 1:
					return xResponse(req, 403, "forbidden"), nil
				case 2:
					res := xResponse(req, 302, "")
					res.Header.Set("Location", location)
					return res, nil
				default:
					t.Errorf("unexpected redirected request %s", req.URL.String())
					return nil, errors.New("must not follow")
				}
			})
			if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 2 {
				t.Fatalf("%s: code=%q calls=%d", name, code, calls.Load())
			}
		})
	}

	t.Run("rejects_second_redirect_hop", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
		c, l, plan := redditFixture(t, request)
		plan.MaxAttempts = 3
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				res := xResponse(req, 302, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
				return res, nil
			case 2:
				res := xResponse(req, 302, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FEMFRAGLAB/new.json?limit=25&raw_json=1")
				return res, nil
			default:
				t.Errorf("unexpected second hop %s", req.URL.String())
				return nil, errors.New("must not follow")
			}
		})
		if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 2 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("transient_proxy_error_on_redirected_request_retries_original_url", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
		c, l, plan := redditFixture(t, request)
		plan.MaxAttempts = 3
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				if req.URL.RequestURI() != "/r/femfraglab/new.json?limit=25&raw_json=1" {
					t.Errorf("call 1 got %s", req.URL.RequestURI())
				}
				res := xResponse(req, 302, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
				return res, nil
			case 2:
				if req.URL.RequestURI() != "/r/FemFragLab/new.json?limit=25&raw_json=1" {
					t.Errorf("call 2 got %s", req.URL.RequestURI())
				}
				return nil, errors.New("reddit prover failed: egress proxy returned HTTP/1.1 502 Bad Gateway")
			case 3:
				if req.URL.RequestURI() != "/r/femfraglab/new.json?limit=25&raw_json=1" {
					t.Errorf("call 3 got %s", req.URL.RequestURI())
				}
				res := xResponse(req, 302, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
				return res, nil
			case 4:
				if req.URL.RequestURI() != "/r/FemFragLab/new.json?limit=25&raw_json=1" {
					t.Errorf("call 4 got %s", req.URL.RequestURI())
				}
				return xResponse(req, 200, redditListing("null")), nil
			default:
				return nil, errors.New("extra")
			}
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 4 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("transient_eof_on_redirected_request_reports_request_failed_on_budget", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
		c, l, plan := redditFixture(t, request)
		plan.MaxAttempts = 3
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1, 3:
				res := xResponse(req, 302, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
				return res, nil
			case 2:
				return nil, io.ErrUnexpectedEOF
			default:
				return nil, errors.New("extra")
			}
		})
		if code := redditRun(c, l, proof); code != "reddit_request_failed" || calls.Load() != 3 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("retryable_502_on_redirected_request_retries_and_respects_budget", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			maxAttempts int
			wantCode    string
			wantCalls   int32
		}{
			{"succeeds_with_budget", 4, "", 4},
			{"exhausts_budget_as_request_failed", 3, "reddit_request_failed", 3},
		} {
			t.Run(tc.name, func(t *testing.T) {
				request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
				c, l, plan := redditFixture(t, request)
				plan.MaxAttempts = tc.maxAttempts
				l.RedditPayload, _ = json.Marshal(plan)
				var calls atomic.Int32
				proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
					switch calls.Add(1) {
					case 1, 3:
						if req.URL.RequestURI() != "/r/femfraglab/new.json?limit=25&raw_json=1" {
							t.Errorf("got %s", req.URL.RequestURI())
						}
						res := xResponse(req, 302, "")
						res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
						return res, nil
					case 2:
						return xResponse(req, 502, "Bad Gateway"), nil
					case 4:
						return xResponse(req, 200, redditListing("null")), nil
					default:
						return nil, errors.New("extra")
					}
				})
				if code := redditRun(c, l, proof); code != tc.wantCode || calls.Load() != tc.wantCalls {
					t.Fatalf("code=%q calls=%d want %q %d", code, calls.Load(), tc.wantCode, tc.wantCalls)
				}
			})
		}
	})

	t.Run("json_redirect_then_403_follows_html_canonical_redirect", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
		c, l, plan := redditFixture(t, request)
		plan.MaxAttempts = 4
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				res := xResponse(req, 302, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
				return res, nil
			case 2:
				return xResponse(req, 403, "forbidden"), nil
			case 3:
				if req.URL.RequestURI() != "/r/femfraglab/new/" {
					t.Errorf("got %s", req.URL.RequestURI())
				}
				res := xResponse(req, 302, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new/")
				return res, nil
			case 4:
				if req.URL.RequestURI() != "/r/FemFragLab/new/" {
					t.Errorf("got %s", req.URL.RequestURI())
				}
				return xResponse(req, 200, `<html>posts</html>`), nil
			default:
				return nil, errors.New("extra")
			}
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 4 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})
}

func TestRedditListingNaturalExhaustion(t *testing.T) {
	for _, op := range []string{"subreddit_listing", "search", "subreddit_search"} {
		t.Run(op, func(t *testing.T) {
			var req coordinator.RedditRequest
			switch op {
			case "subreddit_listing":
				req = coordinator.RedditRequest{Operation: op, Subreddit: "golang", Sort: "new", Limit: 25}
			case "search":
				req = coordinator.RedditRequest{Operation: op, Query: "bitcoin", Limit: 25}
			case "subreddit_search":
				req = coordinator.RedditRequest{Operation: op, Subreddit: "golang", Query: "proof", Limit: 25}
			}
			c, l, plan := redditFixture(t, req)
			for i := 1; i < 3; i++ {
				source := i - 1
				plan.Exchanges = append(plan.Exchanges, redditSpec{Operation: op, Host: "www.reddit.com", Target: redditInitialTarget(req), CursorFrom: &source})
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
				t.Fatalf("%s: code=%q calls=%d", op, code, calls.Load())
			}
		})
	}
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
