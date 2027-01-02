package worker

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	reddit "github.com/teslashibe/reddit-go"
	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/diagnostics"
)

var errRedditAttemptBudget = errors.New("Reddit exchange attempt budget exhausted")

type Reddit struct {
	Config        config.Config
	Base          http.RoundTripper
	Proof         http.RoundTripper
	MinRequestGap time.Duration
}

type redditBinding struct {
	specs              []redditSpec
	proof              http.RoundTripper
	maxAttempts        int
	mu                 sync.Mutex
	next               int
	cursors            map[int]string
	canonicalSubreddit string
	triedHTML          bool
	redirected         bool
	expectRedirect     bool
	exhausted          bool
	blocked            bool
	sent               int
	done               int
	totalSent          int
	verifierAttempts   int
	lastHTTP           int
	retryAfter         time.Duration
}

func (b *redditBinding) noteCursor(index int, cursor string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cursors == nil {
		b.cursors = make(map[int]string)
	}
	b.cursors[index] = cursor
}

func (b *redditBinding) canonicalSub() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.canonicalSubreddit
}

func (b *redditBinding) markExhausted() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.exhausted = true
}

func (b *redditBinding) isExhausted() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.exhausted
}

func redditJSONMatch(spec redditSpec, cursor, canonicalSub string, req *http.Request) bool {
	if req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != spec.Host || req.URL.User != nil {
		return false
	}
	candidates := []string{spec.Target}
	if rewritten, ok := redditRewriteSubredditTarget(spec.Target, canonicalSub); ok {
		candidates = append(candidates, rewritten)
	}
	var got string
	if spec.CursorFrom == nil {
		got = req.URL.RequestURI()
	} else {
		if cursor == "" {
			return false
		}
		u := *req.URL
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil || len(q["after"]) != 1 || q.Get("after") != cursor {
			return false
		}
		q.Del("after")
		u.RawQuery = q.Encode()
		got = u.RequestURI()
	}
	for _, want := range candidates {
		if got == want {
			return true
		}
	}
	return false
}

func redditHTMLMatch(spec redditSpec, cursor, canonicalSub string, req *http.Request) bool {
	if spec.Host != "www.reddit.com" || req.Method != http.MethodGet || req.URL.Scheme != "https" || req.URL.Host != "www.reddit.com" || req.URL.User != nil {
		return false
	}
	got := req.URL.RequestURI()
	for _, alt := range redditHTMLAlternatives(spec.Target, cursor) {
		if got == alt {
			return true
		}
		if rewritten, ok := redditRewriteSubredditTarget(alt, canonicalSub); ok && got == rewritten {
			return true
		}
	}
	return false
}

func redditRetryableStatus(status int) bool {
	return status == http.StatusInternalServerError ||
		status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout
}

func redditPreVerifierProxyError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"egress proxy", "proxyconnect", "socks connect",
		"general socks server failure", "socks5 proxy",
		"public read host unreachable",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

func redditTransientTransportError(err error) bool {
	if redditPreVerifierProxyError(err) {
		return true
	}
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"bad gateway", "service unavailable", "gateway timeout",
		"socks5", "connection reset", "connection refused",
		"broken pipe", "eof", "tls handshake timeout",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

func redditRetryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(value); err == nil && when.After(now) {
		return when.Sub(now)
	}
	return 0
}

func (b *redditBinding) roundTrip(req *http.Request) (*http.Response, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.next >= len(b.specs) || b.blocked {
		return nil, errUnprovenRedditCall
	}
	spec := b.specs[b.next]
	cursor := ""
	if spec.CursorFrom != nil {
		cursor = b.cursors[*spec.CursorFrom]
	}
	var matched bool
	switch {
	case b.expectRedirect:
		b.expectRedirect = false
		if b.triedHTML && redditSupportsCanonicalCommentRedirect(spec) {
			matched = redditCanonicalCommentHTMLMatch(spec, req)
		} else if redditSupportsCanonicalSubredditRedirect(spec) {
			if canonical, ok := redditCanonicalSubredditMatch(spec, cursor, b.triedHTML, req); ok && canonical == b.canonicalSubreddit {
				matched = true
			}
		}
	case !b.triedHTML:
		matched = redditJSONMatch(spec, cursor, b.canonicalSubreddit, req)
	default:
		matched = redditHTMLMatch(spec, cursor, b.canonicalSubreddit, req)
	}
	if !matched {
		return nil, errUnprovenRedditCall
	}
	if b.totalSent >= maxRedditAttempts || (b.maxAttempts > 0 && b.verifierAttempts >= b.maxAttempts) {
		return nil, errRedditAttemptBudget
	}
	b.blocked = true
	b.sent++
	b.totalSent++
	ordinal := b.totalSent
	req = req.WithContext(withXExchange(req.Context(), ordinal))
	response, err := b.proof.RoundTrip(req)
	b.done++
	b.lastHTTP = 0
	if err != nil {
		if !redditPreVerifierProxyError(err) {
			b.verifierAttempts++
		}
		if redditTransientTransportError(err) {
			b.blocked = false
		}
		return nil, err
	}
	b.verifierAttempts++
	b.lastHTTP = response.StatusCode
	switch {
	case response.StatusCode == http.StatusOK:
		b.next++
		b.blocked = false
		b.triedHTML = false
		b.redirected = false
		b.expectRedirect = false
	case response.StatusCode == http.StatusForbidden:
		b.retryAfter = redditRetryAfter(response.Header.Get("Retry-After"), time.Now())
		if !b.triedHTML && len(redditHTMLAlternatives(spec.Target, cursor)) > 0 {
			b.triedHTML = true
			b.blocked = false
		}
	case redditIsRedirectStatus(response.StatusCode) && !b.redirected:
		if b.triedHTML && redditSupportsCanonicalCommentRedirect(spec) {
			if nextReq, ok := redditRedirectLocationRequest(req, response); ok && redditCanonicalCommentHTMLMatch(spec, nextReq) {
				b.redirected = true
				b.expectRedirect = true
				b.blocked = false
			}
		} else if redditSupportsCanonicalSubredditRedirect(spec) {
			if nextReq, ok := redditRedirectLocationRequest(req, response); ok {
				reqSub := redditTargetSubreddit(req.URL.RequestURI())
				if canonical, ok := redditCanonicalSubredditMatch(spec, cursor, b.triedHTML, nextReq); ok && reqSub != "" && canonical != reqSub {
					b.canonicalSubreddit = canonical
					b.redirected = true
					b.expectRedirect = true
					b.blocked = false
				}
			}
		}
	case redditRetryableStatus(response.StatusCode):
		b.blocked = false
	}
	return response, nil
}

func (b *redditBinding) fulfilled() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.next
}

func (b *redditBinding) idle() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sent == b.done
}

func redditProxyInput(raw string) (*xProxyInput, bool) {
	if raw == "" {
		return nil, true
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" && u.Scheme != "socks5" || u.Host == "" {
		return nil, false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || u.Hostname() == "" {
		return nil, false
	}
	proxy := &xProxyInput{Scheme: u.Scheme, Host: u.Hostname(), Port: port}
	if u.User != nil {
		password, _ := u.User.Password()
		proxy.Authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+password))
	}
	return proxy, true
}

func redditEgressTransport(raw string) http.RoundTripper {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(u)
	return transport
}

func (w Reddit) transport(session RedditSession, token string, relay bool) (http.RoundTripper, string, error) {
	proxyURL := session.Proxy
	if proxyURL == "" && w.Config.RedditEgressProxy != nil {
		proxyURL = w.Config.RedditEgressProxy.ForRedditAccount(w.Config.LocalAccountID).URL()
	}
	proxy, ok := redditProxyInput(proxyURL)
	if !ok {
		return nil, "", errors.New("invalid Reddit sticky proxy")
	}
	base := w.Base
	if base == nil {
		base = redditEgressTransport(proxyURL)
	}
	if w.Proof != nil {
		return w.Proof, proxyURL, nil
	}
	return RedditTransport{Prover: w.Config.Prover, Verifier: w.Config.Verifier, VerifierCA: w.Config.VerifierCA, PlaintextFixture: w.Config.VerifierPlaintextFixture, Token: token, Relay: relay, Base: base, Proxy: proxy}, proxyURL, nil
}

func (w Reddit) Run(ctx context.Context, l coordinator.Lease) string {
	plan, deadline, code := validateRedditLease(w.Config, l)
	if code != "" {
		return code
	}
	relay, ok := plan.relay(w.Config)
	relayed := relay && ok
	if relayed && !RelayRestUntil().IsZero() {
		return "service_unavailable"
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	session, stamp, err := readRedditSession(w.Config.RedditSession)
	if err != nil || w.Config.ExpectedRedditStamp != "" && stamp != w.Config.ExpectedRedditStamp {
		return "auth_required"
	}
	proof, _, err := w.transport(session, l.VerifierToken, relayed)
	if err != nil {
		return "auth_required"
	}
	binding := &redditBinding{specs: plan.Exchanges, proof: proof, maxAttempts: plan.MaxAttempts}
	client := reddit.New(&reddit.Options{
		Token: session.Token, Cookies: session.Cookies,
		Transport:          &redditSwitchboard{binding: binding},
		MinRequestGap:      w.MinRequestGap,
		PublicHTMLFallback: true,
	})
	ctx = reddit.WithRateLimitWaitCallback(ctx, func(wait reddit.RateLimitWait) {
		w.limited(time.Until(wait.WaitUntil))
	})
	code, err = w.read(ctx, client, *l.RedditRequest, binding)
	if err == nil && code == "" && binding.fulfilled() != len(plan.Exchanges) && !binding.isExhausted() {
		code = "reddit_incomplete"
	}
	binding.mu.Lock()
	sent, status, wait := binding.totalSent, binding.lastHTTP, binding.retryAfter
	binding.mu.Unlock()
	if wait > 0 && w.Config.AccountCooldown != nil {
		w.Config.AccountCooldown(wait)
	}
	if observe := w.Config.ObserveRedditRead; observe != nil && sent > 0 {
		observe(l.RedditRequest.Operation, status, err == nil && code == "" && status == http.StatusOK)
	}
	if err == nil {
		return code
	}
	if relayed && ctx.Err() != nil && !binding.idle() {
		if misuse, unopened := relayVerdict(err.Error()); !misuse && !unopened {
			noteRelayUnopened()
			return "execution_uncertain"
		}
	}
	return w.failure(ctx, err, client)
}

type redditSwitchboard struct{ binding *redditBinding }

func (s *redditSwitchboard) RoundTrip(req *http.Request) (*http.Response, error) {
	return s.binding.roundTrip(req)
}

func (w Reddit) limited(wait time.Duration) string {
	if w.Config.AccountCooldown != nil {
		w.Config.AccountCooldown(wait)
	}
	return "reddit_rate_limited"
}

func (w Reddit) read(ctx context.Context, client *reddit.Client, request coordinator.RedditRequest, binding *redditBinding) (string, error) {
	page := func() (string, bool) {
		state := client.RateLimit()
		if state.IsLimited() {
			wait := state.ResetIn()
			if state.RetryAfter > wait {
				wait = state.RetryAfter
			}
			if deadline, ok := ctx.Deadline(); ok && wait >= time.Until(deadline) {
				return w.limited(wait), false
			}
		}
		return "", true
	}
	switch request.Operation {
	case "post_info":
		pageCtx := withXExchange(ctx, binding.totalSent+1)
		end := diagnostics.Start(pageCtx, "page_wall", binding.totalSent+1)
		_, err := client.PostInfoContext(pageCtx, request.PostID)
		end(diagnosticOutcome(pageCtx, err))
		return "", err
	case "post_comments":
		pageCtx := withXExchange(ctx, binding.totalSent+1)
		end := diagnostics.Start(pageCtx, "page_wall", binding.totalSent+1)
		remaining := len(binding.specs) - 1
		if remaining == 0 {
			remaining = -1
		}
		post, comments, err := client.PostCommentsContext(pageCtx, request.PostID, &reddit.PostCommentsOptions{
			Sort: request.Sort, Limit: request.Limit, Depth: request.Depth,
			MaxMoreRequests: remaining,
		})
		end(diagnosticOutcome(pageCtx, err))
		if err != nil {
			return "", err
		}
		focal := "t3_" + request.PostID
		if post == nil || post.ID != request.PostID || post.Fullname != "" && post.Fullname != focal {
			return "reddit_incomplete", nil
		}
		for _, comment := range comments {
			if comment.LinkID != focal || comment.ID == "" || comment.Fullname != "" && comment.Fullname != "t1_"+comment.ID {
				return "reddit_incomplete", nil
			}
		}
		return "", nil
	case "search", "subreddit_search", "subreddit_listing":
		cursor := request.After
		pages := len(binding.specs)
		for i := 0; i < pages; i++ {
			if code, ok := page(); !ok {
				return code, nil
			}
			subreddit := request.Subreddit
			if canonical := binding.canonicalSub(); canonical != "" {
				subreddit = canonical
			}
			pageCtx := withXExchange(ctx, binding.totalSent+1)
			end := diagnostics.Start(pageCtx, "page_wall", binding.totalSent+1)
			var listing *reddit.PostListing
			var err error
			switch request.Operation {
			case "search":
				listing, err = client.SearchContext(pageCtx, request.Query, reddit.SearchOptions{Limit: request.Limit, After: cursor, Sort: request.Sort, Time: request.Time})
			case "subreddit_search":
				listing, err = client.SearchInSubredditContext(pageCtx, subreddit, request.Query, reddit.SearchOptions{Limit: request.Limit, After: cursor, Sort: request.Sort, Time: request.Time})
			case "subreddit_listing":
				switch request.Sort {
				case "hot":
					listing, err = client.SubredditHotContext(pageCtx, subreddit, request.Limit, cursor)
				case "new":
					listing, err = client.SubredditNewContext(pageCtx, subreddit, request.Limit, cursor)
				case "top":
					listing, err = client.SubredditTopContext(pageCtx, subreddit, request.Limit, cursor)
				case "rising":
					listing, err = client.SubredditRisingContext(pageCtx, subreddit, request.Limit, cursor)
				}
			}
			end(diagnosticOutcome(pageCtx, err))
			if err != nil {
				return "", err
			}
			if binding.fulfilled() != i+1 || listing == nil {
				return "reddit_incomplete", nil
			}
			if listing.After == "" {
				if i+1 < pages {
					binding.markExhausted()
				}
				break
			}
			cursor = listing.After
			binding.noteCursor(i, cursor)
		}
	}
	return "", nil
}

func redditFailure(ctx context.Context, err error) string {
	var misuse, unopened bool
	if err != nil {
		misuse, unopened = relayVerdict(err.Error())
	}
	if misuse {
		HaltRelay(relayMisuseMarker)
		return "relay_misuse"
	}
	if unopened {
		noteRelayUnopened()
		return "execution_uncertain"
	}
	if ctx.Err() != nil {
		return "expired"
	}
	if errors.Is(err, errUnprovenRedditCall) {
		return "invalid_lease"
	}
	if errors.Is(err, reddit.ErrRateLimited) {
		return "reddit_rate_limited"
	}
	if errors.Is(err, reddit.ErrUnauthorized) {
		return "auth_required"
	}
	return "reddit_request_failed"
}

func (w Reddit) failure(ctx context.Context, err error, client *reddit.Client) string {
	if errors.Is(err, reddit.ErrRateLimited) {
		state := client.RateLimit()
		wait := state.ResetIn()
		if state.RetryAfter > wait {
			wait = state.RetryAfter
		}
		w.limited(wait)
	}
	return redditFailure(ctx, err)
}
