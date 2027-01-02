package worker

import (
	"context"
	"encoding/base64"
	"encoding/json"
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

func (p redditPlan) relay(c config.Config) (relay, ok bool) {
	switch {
	case (p.ProofMode == "" || p.ProofMode == "mpc") && p.ProofPolicy == "":
		return false, true
	case p.ProofMode == "relay" && p.ProofPolicy == redditRelayPolicy:
		return true, c.XRelay && !RelayHalted()
	}
	return false, false
}

func RedditOfferServable(c config.Config, payload json.RawMessage) bool {
	if len(payload) == 0 {
		return true
	}
	var plan struct {
		ProofMode   string `json:"proof_mode"`
		ProofPolicy string `json:"proof_policy"`
	}
	if json.Unmarshal(payload, &plan) != nil {
		return false
	}
	relay, ok := redditPlan{ProofMode: plan.ProofMode, ProofPolicy: plan.ProofPolicy}.relay(c)
	return ok && !(relay && RelayPaused())
}

type redditBinding struct {
	specs              []redditSpec
	proof              http.RoundTripper
	maxAttempts        int
	mu                 sync.Mutex
	next               int
	cursors            map[int]string
	triedHTML          bool
	awaitingRedirect   bool
	redirected         bool
	redirectTarget     string
	canonicalSubreddit string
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

func (b *redditBinding) noteExhausted() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.exhausted = true
}

func (b *redditBinding) isExhausted() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.exhausted
}

func (b *redditBinding) subreddit(requested string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.canonicalSubreddit != "" {
		return b.canonicalSubreddit
	}
	return requested
}

func redditRetryableStatus(status int) bool {
	return status == http.StatusInternalServerError ||
		status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout
}

func redditRedirectStatus(status int) bool {
	return status == http.StatusMovedPermanently ||
		status == http.StatusFound ||
		status == http.StatusTemporaryRedirect ||
		status == http.StatusPermanentRedirect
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

func (b *redditBinding) matchRequest(spec redditSpec, cursor string, req *http.Request) bool {
	switch {
	case b.awaitingRedirect && b.triedHTML && redditSupportsCanonicalCommentRedirect(spec):
		return redditCanonicalCommentHTMLMatch(spec, req)
	case b.awaitingRedirect && redditSupportsCanonicalSubredditRedirect(spec):
		return b.redirectTarget != "" && req.Method == http.MethodGet && req.URL.Scheme == "https" && req.URL.Host == "www.reddit.com" && req.URL.User == nil && req.URL.RequestURI() == b.redirectTarget
	case !b.triedHTML:
		return redditJSONMatch(spec, cursor, req) || (b.canonicalSubreddit != "" && redditCanonicalSubredditMatch(spec, cursor, false, b.canonicalSubreddit, req))
	default:
		return redditHTMLMatch(spec, cursor, req) || (b.canonicalSubreddit != "" && redditCanonicalSubredditMatch(spec, cursor, true, b.canonicalSubreddit, req))
	}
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
	if !b.matchRequest(spec, cursor, req) {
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
			b.awaitingRedirect = false
			b.redirected = false
			b.redirectTarget = ""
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
		b.awaitingRedirect = false
		b.redirected = false
		b.redirectTarget = ""
	case response.StatusCode == http.StatusForbidden:
		b.retryAfter = redditRetryAfter(response.Header.Get("Retry-After"), time.Now())
		if !b.triedHTML && len(redditHTMLAlternatives(spec.Target, cursor)) > 0 {
			b.triedHTML = true
			b.awaitingRedirect = false
			b.redirected = false
			b.redirectTarget = ""
			b.blocked = false
		}
	case redditRedirectStatus(response.StatusCode) && !b.redirected:
		if b.triedHTML && redditSupportsCanonicalCommentRedirect(spec) {
			b.redirected = true
			b.awaitingRedirect = true
			b.blocked = false
		} else if redditSupportsCanonicalSubredditRedirect(spec) {
			if target, canonicalSub, ok := redditCanonicalSubredditRedirectLocation(req, response.Header.Get("Location")); ok {
				b.redirected = true
				b.awaitingRedirect = true
				b.redirectTarget = target
				b.canonicalSubreddit = canonicalSub
				b.blocked = false
			}
		}
	case redditRetryableStatus(response.StatusCode):
		b.awaitingRedirect = false
		b.redirected = false
		b.redirectTarget = ""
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
		Token:              session.Token,
		Cookies:            session.Cookies,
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
			Sort:            request.Sort,
			Limit:           request.Limit,
			Depth:           request.Depth,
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
			pageCtx := withXExchange(ctx, binding.totalSent+1)
			end := diagnostics.Start(pageCtx, "page_wall", binding.totalSent+1)
			var listing *reddit.PostListing
			var err error
			sub := binding.subreddit(request.Subreddit)
			switch request.Operation {
			case "search":
				listing, err = client.SearchContext(pageCtx, request.Query, reddit.SearchOptions{Limit: request.Limit, After: cursor, Sort: request.Sort, Time: request.Time})
			case "subreddit_search":
				listing, err = client.SearchInSubredditContext(pageCtx, sub, request.Query, reddit.SearchOptions{Limit: request.Limit, After: cursor, Sort: request.Sort, Time: request.Time})
			case "subreddit_listing":
				switch request.Sort {
				case "hot":
					listing, err = client.SubredditHotContext(pageCtx, sub, request.Limit, cursor)
				case "new":
					listing, err = client.SubredditNewContext(pageCtx, sub, request.Limit, cursor)
				case "top":
					listing, err = client.SubredditTopContext(pageCtx, sub, request.Limit, cursor)
				case "rising":
					listing, err = client.SubredditRisingContext(pageCtx, sub, request.Limit, cursor)
				}
			}
			end(diagnosticOutcome(pageCtx, err))
			if err != nil {
				return "", err
			}
			if binding.fulfilled() != i+1 || listing == nil {
				return "reddit_incomplete", nil
			}
			cursor = listing.After
			binding.noteCursor(i, cursor)
			if cursor == "" {
				if i+1 < pages {
					binding.noteExhausted()
				}
				break
			}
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
