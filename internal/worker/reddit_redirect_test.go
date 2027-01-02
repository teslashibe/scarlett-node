package worker

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/teslashibe/scarlett-node/internal/coordinator"
)

func TestRedditSearchSortTimeAndInitialAfter(t *testing.T) {
	omitted := coordinator.RedditRequest{Operation: "search", Query: "bitcoin", Limit: 25}
	omittedJSON, err := json.Marshal(omitted)
	if err != nil {
		t.Fatal(err)
	}
	if string(omittedJSON) != `{"operation":"search","query":"bitcoin","limit":25}` {
		t.Fatalf("unexpected omitted JSON: %s", omittedJSON)
	}
	if got := redditInitialTarget(omitted); got != "/search.json?limit=25&q=bitcoin&raw_json=1" {
		t.Fatalf("unexpected omitted target: %s", got)
	}

	for _, bad := range []coordinator.RedditRequest{
		{Operation: "search", Query: "x", Limit: 10, Sort: "bogus"},
		{Operation: "search", Query: "x", Limit: 10, Time: "decade"},
		{Operation: "search", Query: "x", Limit: 10, After: "t1_abc"},
		{Operation: "search", Query: "x", Limit: 10, After: "t3_ABC"},
		{Operation: "search", Query: "x", Limit: 10, After: "t3_"},
		{Operation: "subreddit_listing", Subreddit: "golang", Sort: "new", Time: "week", Limit: 10},
		{Operation: "post_info", PostID: "abc", Time: "day"},
		{Operation: "post_info", PostID: "abc", After: "t3_abc"},
		{Operation: "post_comments", PostID: "abc", Sort: "new", Time: "day", Limit: 5},
		{Operation: "post_comments", PostID: "abc", Sort: "new", After: "t3_abc", Limit: 5},
	} {
		if validRedditPublicRequest(&bad) {
			t.Fatalf("expected request to be rejected: %+v", bad)
		}
	}

	t.Run("search_sort_time_and_initial_after_chain", func(t *testing.T) {
		request := coordinator.RedditRequest{
			Operation: "search",
			Query:     "bitcoin",
			Sort:      "new",
			Time:      "week",
			After:     "t3_init1",
			Limit:     25,
		}
		c, l, plan := redditFixture(t, request)
		wantInitial := "/search.json?after=t3_init1&limit=25&q=bitcoin&raw_json=1&sort=new&t=week"
		wantBase := "/search.json?limit=25&q=bitcoin&raw_json=1&sort=new&t=week"
		if plan.Exchanges[0].Target != wantInitial {
			t.Fatalf("got initial %q want %q", plan.Exchanges[0].Target, wantInitial)
		}
		alts := redditHTMLAlternatives(wantInitial, "")
		wantHTML := "/search/?cursor=t3_init1&q=bitcoin&sort=new&t=week&type=posts"
		if len(alts) != 1 || alts[0] != wantHTML {
			t.Fatalf("got html alts %v want [%s]", alts, wantHTML)
		}
		source := 0
		plan.Exchanges = append(plan.Exchanges, redditSpec{
			Operation:  request.Operation,
			Host:       "www.reddit.com",
			Target:     wantBase,
			CursorFrom: &source,
		})
		plan.MaxAttempts = 4
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				if req.URL.RequestURI() != wantInitial {
					t.Errorf("page 0 uri %q want %q", req.URL.RequestURI(), wantInitial)
				}
				return xResponse(req, 200, redditListing(`"t3_next2"`)), nil
			case 2:
				wantPage1 := "/search.json?after=t3_next2&limit=25&q=bitcoin&raw_json=1&sort=new&t=week"
				if req.URL.RequestURI() != wantPage1 {
					t.Errorf("page 1 uri %q want %q", req.URL.RequestURI(), wantPage1)
				}
				return xResponse(req, 200, redditListing("null")), nil
			default:
				t.Errorf("unexpected request %s", req.URL.String())
				return xResponse(req, 500, ""), nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("subreddit_search_sort_time_and_html_fallback", func(t *testing.T) {
		request := coordinator.RedditRequest{
			Operation: "subreddit_search",
			Subreddit: "golang",
			Query:     "proof",
			Sort:      "top",
			Time:      "month",
			After:     "t3_init2",
			Limit:     10,
		}
		c, l, _ := redditFixture(t, request)
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				return xResponse(req, 403, "blocked"), nil
			case 2:
				want := "/r/golang/search/?cursor=t3_init2&q=proof&restrict_sr=on&sort=top&t=month&type=posts"
				if req.URL.RequestURI() != want {
					t.Errorf("html uri %q want %q", req.URL.RequestURI(), want)
				}
				return xResponse(req, 200, `<html>ok</html>`), nil
			default:
				t.Errorf("unexpected request %s", req.URL.String())
				return xResponse(req, 500, ""), nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("subreddit_listing_initial_after_html_alternative", func(t *testing.T) {
		request := coordinator.RedditRequest{
			Operation: "subreddit_listing",
			Subreddit: "femfraglab",
			Sort:      "new",
			After:     "t3_init3",
			Limit:     25,
		}
		c, l, plan := redditFixture(t, request)
		wantInitial := "/r/femfraglab/new.json?after=t3_init3&limit=25&raw_json=1"
		wantBase := "/r/femfraglab/new.json?limit=25&raw_json=1"
		if plan.Exchanges[0].Target != wantInitial {
			t.Fatalf("got initial %q want %q", plan.Exchanges[0].Target, wantInitial)
		}
		b64 := url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("t3_init3")))
		wantHTML := "/svc/shreddit/community-more-posts/new/?after=" + b64 + "&feedLength=0&name=femfraglab&t=DAY"
		alts := redditHTMLAlternatives(wantInitial, "")
		if len(alts) != 1 || alts[0] != wantHTML {
			t.Fatalf("got html alts %v want [%s]", alts, wantHTML)
		}
		source := 0
		plan.Exchanges = append(plan.Exchanges, redditSpec{
			Operation:  request.Operation,
			Host:       "www.reddit.com",
			Target:     wantBase,
			CursorFrom: &source,
		})
		plan.MaxAttempts = 4
		l.RedditPayload, _ = json.Marshal(plan)
		if _, ok := normalizeRedditPlan(request, plan); !ok {
			t.Fatal("expected plan with initial after to normalize")
		}
		badPlan := plan
		badPlan.Exchanges = append([]redditSpec(nil), plan.Exchanges...)
		badPlan.Exchanges[1].Target = wantInitial
		if _, ok := normalizeRedditPlan(request, badPlan); ok {
			t.Fatal("expected exchange 1 carrying initial after to be rejected")
		}
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				return xResponse(req, 403, "blocked"), nil
			case 2:
				if req.URL.RequestURI() != wantHTML {
					t.Errorf("html uri %q want %q", req.URL.RequestURI(), wantHTML)
				}
				return xResponse(req, 200, `<html>ok</html>`), nil
			default:
				t.Errorf("unexpected request %s", req.URL.String())
				return xResponse(req, 500, ""), nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})
}

func TestRedditCanonicalSubredditRedirect(t *testing.T) {
	for _, status := range []int{
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
	} {
		request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
		c, l, plan := redditFixture(t, request)
		source := 0
		plan.Exchanges = append(plan.Exchanges, redditSpec{
			Operation:  request.Operation,
			Host:       "www.reddit.com",
			Target:     plan.Exchanges[0].Target,
			CursorFrom: &source,
		})
		plan.MaxAttempts = 6
		l.RedditPayload, _ = json.Marshal(plan)
		var paths []string
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			paths = append(paths, req.URL.RequestURI())
			switch len(paths) {
			case 1:
				res := xResponse(req, status, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
				return res, nil
			case 2:
				return xResponse(req, 200, redditListing(`"t3_p1"`)), nil
			case 3:
				return xResponse(req, 403, "blocked"), nil
			case 4:
				return xResponse(req, 200, `<html>page 1</html>`), nil
			default:
				t.Fatalf("unexpected call %d: %s", len(paths), req.URL.String())
				return nil, nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || len(paths) != 4 {
			t.Fatalf("status=%d code=%q paths=%v", status, code, paths)
		}
		b64 := url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("t3_p1")))
		wantHTML := "/svc/shreddit/community-more-posts/new/?after=" + b64 + "&feedLength=0&name=FemFragLab&t=DAY"
		if paths[1] != "/r/FemFragLab/new.json?limit=25&raw_json=1" || paths[3] != wantHTML {
			t.Fatalf("status=%d unexpected canonical paths=%v want html=%s", status, paths, wantHTML)
		}
	}

	t.Run("subreddit_search_html_canonical_redirect", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "subreddit_search", Subreddit: "femfraglab", Query: "vanilla", Limit: 10}
		c, l, plan := redditFixture(t, request)
		plan.MaxAttempts = 3
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				return xResponse(req, 403, "blocked"), nil
			case 2:
				res := xResponse(req, http.StatusFound, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/search/?q=vanilla&restrict_sr=on&type=posts")
				return res, nil
			case 3:
				if req.URL.RequestURI() != "/r/FemFragLab/search/?q=vanilla&restrict_sr=on&type=posts" {
					t.Errorf("unexpected redirected search uri: %s", req.URL.RequestURI())
				}
				return xResponse(req, 200, `<html>ok</html>`), nil
			default:
				t.Fatalf("unexpected call %s", req.URL.String())
				return nil, nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 3 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("community_more_posts_initial_after_canonical_redirect", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", After: "t3_init", Limit: 25}
		c, l, plan := redditFixture(t, request)
		plan.MaxAttempts = 3
		l.RedditPayload, _ = json.Marshal(plan)
		b64 := url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("t3_init")))
		wantCanon := "/svc/shreddit/community-more-posts/new/?after=" + b64 + "&feedLength=0&name=FemFragLab&t=DAY"
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				return xResponse(req, 403, "blocked"), nil
			case 2:
				res := xResponse(req, http.StatusFound, "")
				res.Header.Set("Location", "https://www.reddit.com"+wantCanon)
				return res, nil
			case 3:
				if req.URL.RequestURI() != wantCanon {
					t.Errorf("unexpected uri %s", req.URL.RequestURI())
				}
				return xResponse(req, 200, `<html>ok</html>`), nil
			default:
				t.Fatalf("unexpected call %s", req.URL.String())
				return nil, nil
			}
		})
		if code := redditRun(c, l, proof); code != "" || calls.Load() != 3 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	for _, tc := range []struct {
		name     string
		req      coordinator.RedditRequest
		location string
	}{
		{"cross_host", coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}, "https://evil.example/r/FemFragLab/new.json?limit=25&raw_json=1"},
		{"scheme_downgrade", coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}, "http://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1"},
		{"old_reddit", coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}, "https://old.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1"},
		{"login", coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}, "https://www.reddit.com/login?dest=%2Fr%2Ffemfraglab%2Fnew.json"},
		{"quarantine", coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}, "https://www.reddit.com/r/FemFragLab/new.json?limit=25&quarantine=1&raw_json=1"},
		{"different_subreddit", coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}, "https://www.reddit.com/r/other/new.json?limit=25&raw_json=1"},
		{"different_query", coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}, "https://www.reddit.com/r/FemFragLab/new.json?limit=50&raw_json=1"},
		{"same_case", coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}, "https://www.reddit.com/r/femfraglab/new.json?limit=25&raw_json=1"},
		{"sitewide_search", coordinator.RedditRequest{Operation: "search", Query: "perfume", Limit: 25}, "https://www.reddit.com/search.json?limit=25&q=perfume&raw_json=1"},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			c, l, plan := redditFixture(t, tc.req)
			plan.MaxAttempts = 3
			l.RedditPayload, _ = json.Marshal(plan)
			var calls atomic.Int32
			proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if calls.Add(1) > 1 {
					t.Fatalf("disallowed redirect target reached proof: %s", req.URL.String())
				}
				res := xResponse(req, http.StatusFound, "")
				res.Header.Set("Location", tc.location)
				return res, nil
			})
			if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 1 {
				t.Fatalf("%s: code=%q calls=%d", tc.name, code, calls.Load())
			}
		})
	}

	t.Run("reject_second_redirect_hop", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
		c, l, plan := redditFixture(t, request)
		plan.MaxAttempts = 4
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				res := xResponse(req, http.StatusFound, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
				return res, nil
			case 2:
				res := xResponse(req, http.StatusFound, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FEMFRAGLAB/new.json?limit=25&raw_json=1")
				return res, nil
			default:
				t.Fatalf("second redirect hop reached proof: %s", req.URL.String())
				return nil, nil
			}
		})
		if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 2 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("reject_same_case_self_redirect_after_canonical_learned", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
		c, l, plan := redditFixture(t, request)
		source := 0
		plan.Exchanges = append(plan.Exchanges, redditSpec{
			Operation:  request.Operation,
			Host:       "www.reddit.com",
			Target:     plan.Exchanges[0].Target,
			CursorFrom: &source,
		})
		plan.MaxAttempts = 6
		l.RedditPayload, _ = json.Marshal(plan)
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				res := xResponse(req, http.StatusFound, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
				return res, nil
			case 2:
				return xResponse(req, 200, redditListing(`"t3_p1"`)), nil
			case 3:
				res := xResponse(req, http.StatusFound, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?after=t3_p1&limit=25&raw_json=1")
				return res, nil
			default:
				t.Fatalf("same-case self-redirect reached proof: %s", req.URL.String())
				return nil, nil
			}
		})
		if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 3 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})

	t.Run("reject_same_case_self_redirect_html_more_posts", func(t *testing.T) {
		request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
		c, l, plan := redditFixture(t, request)
		source := 0
		plan.Exchanges = append(plan.Exchanges, redditSpec{
			Operation:  request.Operation,
			Host:       "www.reddit.com",
			Target:     plan.Exchanges[0].Target,
			CursorFrom: &source,
		})
		plan.MaxAttempts = 6
		l.RedditPayload, _ = json.Marshal(plan)
		b64 := url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("t3_p1")))
		sameMore := "/svc/shreddit/community-more-posts/new/?after=" + b64 + "&feedLength=0&name=FemFragLab&t=DAY"
		var calls atomic.Int32
		proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				res := xResponse(req, http.StatusFound, "")
				res.Header.Set("Location", "https://www.reddit.com/r/FemFragLab/new.json?limit=25&raw_json=1")
				return res, nil
			case 2:
				return xResponse(req, 200, redditListing(`"t3_p1"`)), nil
			case 3:
				return xResponse(req, 403, "blocked"), nil
			case 4:
				res := xResponse(req, http.StatusFound, "")
				res.Header.Set("Location", "https://www.reddit.com"+sameMore)
				return res, nil
			default:
				t.Fatalf("same-case HTML self-redirect reached proof: %s", req.URL.String())
				return nil, nil
			}
		})
		if code := redditRun(c, l, proof); code != "invalid_lease" || calls.Load() != 4 {
			t.Fatalf("code=%q calls=%d", code, calls.Load())
		}
	})
}

func TestRedditListingNaturalExhaustion(t *testing.T) {
	request := coordinator.RedditRequest{Operation: "subreddit_listing", Subreddit: "femfraglab", Sort: "new", Limit: 25}
	c, l, plan := redditFixture(t, request)
	for i := 1; i < 3; i++ {
		source := i - 1
		plan.Exchanges = append(plan.Exchanges, redditSpec{
			Operation:  request.Operation,
			Host:       "www.reddit.com",
			Target:     plan.Exchanges[0].Target,
			CursorFrom: &source,
		})
	}
	plan.MaxAttempts = 6
	l.RedditPayload, _ = json.Marshal(plan)
	observed := 0
	c.ObserveRedditRead = func(op string, status int, served bool) {
		observed++
		if op != "subreddit_listing" || status != 200 || !served {
			t.Errorf("unexpected observation %q %d %t", op, status, served)
		}
	}
	var calls atomic.Int32
	proof := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return xResponse(req, 200, redditListing(`"t3_p1"`)), nil
		}
		return xResponse(req, 200, redditListing("null")), nil
	})
	if code := redditRun(c, l, proof); code != "" || calls.Load() != 2 || observed != 1 {
		t.Fatalf("code=%q calls=%d observed=%d", code, calls.Load(), observed)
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
