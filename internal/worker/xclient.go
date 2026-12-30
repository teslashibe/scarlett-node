package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/diagnostics"
	x "github.com/teslashibe/x-go"
)

const xMinGap = 2500 * time.Millisecond

const DefaultXRefresh = 6 * time.Hour

const xBuildTimeout = 30 * time.Second

const xRetryBase = time.Minute

var errXSession = errors.New("local X session unavailable")

var errXDropped = errors.New("x client dropped during refresh")

type XClients struct {
	Base http.RoundTripper

	mu       sync.Mutex
	accounts map[string]*xAccount

	identities map[string]*xIdentityDomain

	observe         func(path, stamp, code string)
	observeIdentity func(path string, identity VerifiedXIdentity)

	refreshAdmission func(path string) bool

	minGap time.Duration

	retry time.Duration

	log io.Writer
}

func NewXClients() *XClients { return &XClients{accounts: map[string]*xAccount{}} }

var defaultXClients = NewXClients()

func DefaultXClients() *XClients { return defaultXClients }

type XAccount struct{ ID, Path string }

func (c *XClients) Observe(f func(path, stamp, code string)) {
	c.mu.Lock()
	c.observe = f
	c.mu.Unlock()
}

func (c *XClients) RefreshAdmission(f func(path string) bool) {
	c.mu.Lock()
	c.refreshAdmission = f
	c.mu.Unlock()
}

func (c *XClients) canRefresh(path string) bool {
	c.mu.Lock()
	admit := c.refreshAdmission
	c.mu.Unlock()
	return admit == nil || admit(path)
}

func (c *XClients) Warm(ctx context.Context, cfg config.Config, accounts []XAccount) {
	for _, acct := range accounts {
		if ctx.Err() != nil {
			return
		}
		a := c.account(cfg, acct.ID, acct.Path, nil)
		warm, err := a.acquire(ctx, nil, false)
		if err != nil {
			a.logf("x client warm-up failed for account %s: %s", a.id, xFailure(context.Background(), err))
			continue
		}

		if warm.client.TransactionInitErr() == nil {
			a.logf("x client ready for account %s", a.id)
		}
	}
}

func (c *XClients) Ensure(cfg config.Config, accounts []XAccount) {
	observe := c.observer()
	for started, i := false, 0; i < len(accounts); i++ {
		stamp, built := c.account(cfg, accounts[i].ID, accounts[i].Path, nil).ensure(!started)
		started = started || built
		if stamp != "" {
			if identity, ok := c.VerifiedIdentity(accounts[i].Path); ok {
				c.reportIdentity(accounts[i].Path, identity)
			}
			if observe != nil {
				observe(accounts[i].Path, stamp, "")
			}
		}
	}
}

func (c *XClients) Retain(keep map[string]bool) {
	c.mu.Lock()
	var gone []*xAccount
	for path, a := range c.accounts {
		if !keep[path] {
			delete(c.accounts, path)
			gone = append(gone, a)
		}
	}
	c.mu.Unlock()
	for _, a := range gone {
		a.close()
	}
}

func (c *XClients) Stop() {
	c.mu.Lock()
	accounts := c.accounts
	c.accounts = map[string]*xAccount{}
	c.mu.Unlock()
	for _, a := range accounts {
		a.close()
	}
}

func (c *XClients) gap() time.Duration {
	if c.minGap > 0 {
		return c.minGap
	}
	return xMinGap
}

func (c *XClients) retryBase() time.Duration {
	if c.retry > 0 {
		return c.retry
	}
	return xRetryBase
}

func (c *XClients) observer() func(path, stamp, code string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.observe
}

func (c *XClients) account(cfg config.Config, id, path string, base http.RoundTripper) *xAccount {
	c.mu.Lock()
	defer c.mu.Unlock()
	if a, ok := c.accounts[path]; ok {
		return a
	}
	if base == nil {
		base = c.Base
	}
	if base == nil {
		if t := xEgressTransport(cfg.XEgressProxy, id); t != nil {
			base = t
		}
	}
	if base == nil {
		base = http.DefaultTransport
	}
	if id == "" {
		id = "x_read"
	}
	a := &xAccount{clients: c, id: id, path: path, board: &xSwitchboard{base: base}, timeout: cfg.InferenceTimeout, refresh: cfg.XRefresh, explicitRefresh: cfg.XRefresh > 0, quotaBudget: cfg.XPacingMode == "quota_budget", stop: make(chan struct{}), kick: make(chan struct{}, 1)}
	if a.timeout <= 0 {
		a.timeout = xBuildTimeout
	}
	if a.refresh <= 0 {
		a.refresh = DefaultXRefresh
	}
	c.accounts[path] = a
	go a.refresher()
	return a
}

type xAccount struct {
	reads              ProviderReads
	readIdentity       VerifiedXIdentity
	clients            *XClients
	id, path           string
	board              *xSwitchboard
	timeout            time.Duration
	refresh            time.Duration
	explicitRefresh    bool
	idleBootstrapTries int
	quotaBudget        bool

	mu      sync.Mutex
	current *xWarm
	build   *xBuild
	gen     uint64
	stop    chan struct{}
	stopped bool

	acquiring int

	kick chan struct{}

	ids map[string]string

	failed  string
	refused bool
	backoff time.Duration
	retryAt time.Time
}

type xWarm struct {
	client   *x.Client
	identity VerifiedXIdentity
	stamp    string
	ids      map[string]string
	replay   *xValidation
	gen      uint64

	lastReq atomic.Int64

	servedReads atomic.Int64
}

func (w *xWarm) pacingWait(minGap time.Duration) (wait, reset time.Duration) {
	eligibility := w.client.NextEligibility(time.Now())
	reset = eligibility.Quota.ResetIn()
	if eligibility.Reason == "gap" {
		return 0, reset
	}
	return max(time.Until(eligibility.At), 0), reset
}

func (w *xWarm) exhausted() time.Duration {
	if rs := w.client.RateLimit(); rs.Remaining <= 0 {
		return rs.ResetIn()
	}
	return 0
}

func (w *xWarm) serves(ids map[string]string, strict bool) bool {
	for op, qid := range ids {
		have, ok := w.ids[op]
		if ok && have != qid || !ok && strict {
			return false
		}
	}
	return true
}

type xBuild struct {
	done chan struct{}
	kind string
	warm *xWarm
	err  error
}

func xSwap(kind string) bool { return kind == "refresh" || kind == "replay" }

func xRefused(e error) bool {
	return xAuthFailure(e) && !errors.Is(e, x.ErrRateLimited) && !errors.Is(e, x.ErrNotFound)
}

func (a *xAccount) acquire(ctx context.Context, ids map[string]string, strict bool) (*xWarm, error) {
	end := diagnostics.Start(ctx, "client_acquire", 0)
	outcome := "error"
	defer func() { end(outcome) }()
	waited := false
	for inherited := 0; ; {
		_, stamp, err := readXSession(a.path)
		if err != nil {
			return nil, errXSession
		}
		a.mu.Lock()
		if a.stopped {
			a.mu.Unlock()
			return nil, errXDropped
		}
		cur := a.current
		rotated := cur != nil && cur.stamp != stamp
		if cur != nil && cur.stamp != stamp {

			a.current, cur = nil, nil
			a.logf("x session for account %s changed; rebuilding its client", a.id)
		}
		if cur != nil && cur.serves(ids, strict) {
			a.mu.Unlock()
			outcome = "cache_hit"
			if waited {
				outcome = "cache_miss"
			}
			return cur, nil
		}
		b := a.build
		if b == nil {
			b = a.startBuild(cur, ids, "")
		}
		a.mu.Unlock()
		waited = true
		var endRebuild func(string)
		if strict || cur != nil || rotated || b.kind == "rebuild" || b.kind == "replay" {
			endRebuild = diagnostics.Start(ctx, "client_rebuild", 0)
		}
		select {
		case <-b.done:
			if endRebuild != nil {
				endRebuild(diagnosticOutcome(ctx, b.err))
			}
		case <-ctx.Done():
			outcome = "cancelled"
			if endRebuild != nil {
				endRebuild(outcome)
			}
			return nil, ctx.Err()
		}

		if _, now, err := readXSession(a.path); err != nil {
			return nil, errXSession
		} else if now != stamp {
			continue
		}
		a.mu.Lock()
		stopped := a.stopped
		a.mu.Unlock()
		if stopped {
			return nil, errXDropped
		}
		if b.err != nil {
			if xSwap(b.kind) && inherited < 2 {
				inherited++
				continue
			}
			return nil, b.err
		}

		if b.warm.stamp == stamp && b.warm.serves(ids, strict) {
			outcome = "cache_miss"
			return b.warm, nil
		}
	}
}

func (a *xAccount) drop(warm *xWarm) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current != warm {
		return
	}
	a.current = nil
	a.logf("x client for account %s dropped after an authentication failure; rebuilding", a.id)
	if a.build == nil {
		a.startBuild(nil, warm.ids, "rebuild")
	}
}

func (a *xAccount) replace(warm *xWarm) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current != warm || a.build != nil || a.stopped {
		return
	}
	a.logf("x client for account %s is being replaced after a job ended waiting for its request slot", a.id)
	a.startBuild(warm, nil, "replay")
}

func (a *xAccount) ensure(start bool) (validatedStamp string, built bool) {
	_, stamp, err := readXSession(a.path)
	if err != nil {
		return "", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped {
		return "", false
	}
	if a.current != nil && a.current.stamp == stamp {
		return stamp, false
	}
	if !start || a.build != nil {
		return "", false
	}
	if a.failed != stamp {

		a.failed, a.refused, a.backoff, a.retryAt = "", false, 0, time.Time{}
	}
	if a.refused || time.Now().Before(a.retryAt) {
		return "", false
	}
	if a.current != nil {
		a.logf("x session for account %s changed; rebuilding its client", a.id)
	}
	a.startBuild(a.current, a.ids, "warm")
	return "", true
}

func (a *xAccount) noteFailure(stamp string, err error) {
	if a.failed != stamp || a.backoff <= 0 {
		a.backoff = a.clients.retryBase()
	} else {
		a.backoff *= 2
	}
	a.backoff = min(a.backoff, a.refresh)
	a.failed = stamp
	wait := a.backoff

	var limited *x.RateLimitError
	if errors.As(err, &limited) && limited.Wait > wait {
		wait = limited.Wait
	}
	a.retryAt = time.Now().Add(wait)
}

func (a *xAccount) startBuild(prior *xWarm, ids map[string]string, kind string) *xBuild {
	merged := map[string]string{}
	if prior != nil {
		for k, v := range prior.ids {
			merged[k] = v
		}
	}
	for k, v := range ids {
		merged[k] = v
	}
	b := &xBuild{done: make(chan struct{}), kind: kind}
	a.build = b
	go a.run(b, prior, merged)
	return b
}

func (a *xAccount) run(b *xBuild, prior *xWarm, ids map[string]string) {
	defer close(b.done)
	ctx, cancel := context.WithTimeout(context.Background(), a.timeout)
	defer cancel()
	go func() {
		select {
		case <-a.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	warm, stamp, asked, err := a.construct(ctx, prior, ids, b.kind)
	a.mu.Lock()
	a.build = nil
	if err == nil && xSwap(b.kind) {
		switch {
		case a.current == nil:

			err = errXDropped
		case warm.client.TransactionInitErr() != nil && a.current.client.TransactionInitErr() == nil:

			err = fmt.Errorf("%w: transaction bootstrap failed: %v", x.ErrRequestFailed, warm.client.TransactionInitErr())
		}
	}

	report := asked && !a.stopped && !errors.Is(err, errXDropped)
	code := ""
	if err != nil {
		b.err = err
		code = xFailure(context.Background(), err)
		if code == "auth_required" && asked && !xRefused(err) {

			code = "x_request_failed"
		}
		switch {
		case a.stopped || errors.Is(err, errXDropped):
		case xRefused(err):

			a.failed, a.refused = stamp, true
			if a.current != nil && (a.current.stamp != stamp || b.kind == "refresh" && a.current == prior) {
				a.current = nil
			}
		case b.kind == "refresh":

			report = false
		case !xSwap(b.kind):
			a.noteFailure(stamp, err)
		}
		switch b.kind {
		case "rebuild":
			a.logf("x client rebuild for account %s failed: %s", a.id, code)
		case "warm":
			a.logf("x client warm-up failed for account %s: %s", a.id, code)
		}
	} else {
		a.gen++
		warm.gen = a.gen
		if !a.stopped {
			a.current = warm
		}
		b.warm = warm
		a.ids = warm.ids
		a.failed, a.refused, a.backoff, a.retryAt = "", false, 0, time.Time{}
		degraded := warm.client.TransactionInitErr() != nil
		if degraded && !xSwap(b.kind) {

			a.logf("x client for account %s has no transaction-ID material; the bootstrap will be retried", a.id)
			select {
			case a.kick <- struct{}{}:
			default:
			}
		}
		switch {
		case b.kind == "rebuild":
			a.logf("x client rebuilt for account %s", a.id)
		case b.kind == "warm" && !degraded:
			a.logf("x client ready for account %s", a.id)
		}
	}
	identityReport := err == nil && !a.stopped
	a.syncIdentityDomains()
	a.mu.Unlock()
	if identityReport {
		a.clients.reportIdentity(a.path, warm.identity)
	}
	observe := a.clients.observer()
	if !report || observe == nil {
		return
	}

	if _, now, e := readXSession(a.path); e != nil || now != stamp {
		return
	}

	observe(a.path, stamp, code)
}

func (a *xAccount) construct(ctx context.Context, prior *xWarm, ids map[string]string, kind string) (*xWarm, string, bool, error) {
	session, stamp, err := readXSession(a.path)
	if err != nil {
		return nil, "", false, errXSession
	}

	session.Proxy = ""

	con := &xConstruction{revalidate: kind == "refresh"}
	if prior != nil && prior.stamp == stamp && prior.replay != nil && prior.replay.complete() {
		con.replay = prior.replay
	}
	defer con.done.Store(true)
	hc := &http.Client{Transport: a.board, Timeout: a.timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	gap := a.clients.gap()
	if a.explicitRefresh && a.refresh > 0 && a.refresh < gap {
		gap = a.refresh
	}
	client, err := session.NewClient(withXConstruction(ctx, con), x.WithHTTPClient(hc), x.WithRetry(1, time.Millisecond), x.WithQueryIDs(ids), x.WithMinRequestGap(gap), x.WithRequestJitter(gap/2), x.WithQuotaBurst(a.quotaBudget), x.WithIdentityPacing(a.pacingFor))
	if err != nil {
		return nil, stamp, con.asked.Load(), err
	}
	identity, err := verifiedXClient(ctx, client)
	if err != nil {
		return nil, stamp, con.asked.Load(), err
	}
	identity.Stamp = stamp
	replay := con.replay
	if replay == nil {
		replay = &con.captured
	}
	warm := &xWarm{client: client, identity: identity, stamp: stamp, ids: ids, replay: replay}
	warm.lastReq.Store(time.Now().UnixNano())
	return warm, stamp, con.asked.Load(), nil
}

func (a *xAccount) refreshNow() error { return a.swap("refresh") }

func (a *xAccount) swap(kind string) error {
	a.mu.Lock()
	cur := a.current
	if cur == nil || a.build != nil {
		a.mu.Unlock()
		return nil
	}
	b := a.startBuild(cur, nil, kind)
	a.mu.Unlock()
	<-b.done
	if b.err == nil {
		if b.warm.client.TransactionInitErr() != nil {
			a.logf("x client for account %s still has no transaction-ID material; the bootstrap will be retried", a.id)
		} else {
			a.logf("x client refreshed for account %s", a.id)
		}
		return nil
	}
	a.mu.Lock()
	if errors.Is(b.err, errXSession) && a.current == cur {

		a.current = nil
	}
	kept := a.current != nil
	a.mu.Unlock()
	switch {
	case xRefused(b.err):
		a.logf("x session for account %s was refused by X; its client is dropped until the session file changes", a.id)
	case kept:
		a.logf("x client refresh failed for account %s: %s; keeping the current client", a.id, xFailure(context.Background(), b.err))
	default:
		a.logf("x client refresh for account %s discarded: %s; the client is rebuilt in the background or by the next job", a.id, xFailure(context.Background(), b.err))
	}
	return b.err
}

func (a *xAccount) degraded() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.current != nil && a.current.client.TransactionInitErr() != nil
}

func xJitterWait(d time.Duration) time.Duration {
	if d < time.Minute {
		return d
	}
	fifth := d / 5
	span := fifth + fifth
	if span <= 0 {
		return d
	}
	return (d - fifth) + time.Duration(rand.Int64N(int64(span)))
}

func (a *xAccount) noteJob() {
	a.mu.Lock()
	a.idleBootstrapTries = 0
	a.mu.Unlock()
}

func (a *xAccount) refresher() {
	wait, next := a.refresh, a.clients.retryBase()
	timer := time.NewTimer(xJitterWait(wait))
	defer timer.Stop()
	for {
		select {
		case <-a.stop:
			return
		case <-a.kick:
			next = a.clients.retryBase()
		case <-timer.C:
			if !a.clients.canRefresh(a.path) {
				timer.Reset(xJitterWait(wait))
				continue
			}
			idle := false
			if !a.explicitRefresh {
				a.mu.Lock()
				idle = a.current != nil && a.current.servedReads.Load() == 0
				degraded := a.current != nil && a.current.client.TransactionInitErr() != nil
				capped := idle && degraded && a.idleBootstrapTries >= 3
				if idle && degraded && !capped {
					a.idleBootstrapTries++
				}
				a.mu.Unlock()
				if idle && !degraded {
					next = a.clients.retryBase()
					wait = a.refresh
					timer.Reset(xJitterWait(wait))
					continue
				}
				if capped {
					wait = a.refresh
					timer.Reset(xJitterWait(wait))
					continue
				}
			}
			kind := "refresh"
			if (wait < a.refresh || !a.explicitRefresh && idle) && a.degraded() {
				kind = "replay"
			}
			_ = a.swap(kind)
			if !a.degraded() {
				next = a.clients.retryBase()
				wait = a.refresh
				timer.Reset(xJitterWait(wait))
				continue
			}
		}
		wait = min(next, a.refresh)
		next = min(next*2, a.refresh)
		timer.Reset(xJitterWait(wait))
	}
}

func (a *xAccount) close() {
	a.mu.Lock()
	if !a.stopped {
		a.stopped = true
		close(a.stop)
	}
	a.current = nil
	if a.acquiring == 0 {
		a.detachIdentityDomains()
	}
	a.mu.Unlock()
}

func (a *xAccount) generation() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current == nil {
		return 0
	}
	return a.current.gen
}

func (a *xAccount) logf(format string, args ...any) {
	w := a.clients.log
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintf(w, format+"\n", args...)
}

type xSwitchboard struct{ base http.RoundTripper }

func (s *xSwitchboard) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || r.URL.Scheme != "https" || r.URL.User != nil {
		return nil, errUnprovenXCall
	}
	if b := xBindingFrom(r.Context()); b != nil {
		return b.roundTrip(r)
	}
	if con := xConstructionFrom(r.Context()); con != nil && !con.done.Load() {
		return con.roundTrip(s.base, r)
	}
	return nil, errUnprovenXCall
}

type xBinding struct {
	specs []xSpec
	proof http.RoundTripper

	warm *xWarm

	stageGap time.Duration
	mu       sync.Mutex
	next     int

	sent int

	stale bool

	answer *xAnswerTap
}

type xBindingKey struct{}

func withXBinding(ctx context.Context, b *xBinding) context.Context {
	return context.WithValue(ctx, xBindingKey{}, b)
}
func xBindingFrom(ctx context.Context) *xBinding {
	b, _ := ctx.Value(xBindingKey{}).(*xBinding)
	return b
}

func (b *xBinding) roundTrip(r *http.Request) (*http.Response, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	exchange := b.next + 1
	endBinding := diagnostics.Start(r.Context(), "binding_check", exchange)
	bound := false
	defer func() {
		if !bound {
			endBinding("error")
		}
	}()
	if r.URL.Host != "x.com" || b.next >= len(b.specs) {
		return nil, errUnprovenXCall
	}
	s := b.specs[b.next]
	if r.URL.Path != "/i/api/graphql/"+s.QueryID+"/"+s.Operation || r.URL.Fragment != "" {
		if b.next == 0 && strings.HasPrefix(r.URL.Path, "/i/api/graphql/") && strings.HasSuffix(r.URL.Path, "/"+s.Operation) {
			b.stale = true
		}
		return nil, errUnprovenXCall
	}
	q := r.URL.Query()
	for k, v := range q {
		if len(v) != 1 || k != "variables" && k != "features" && k != "fieldToggles" {
			return nil, errUnprovenXCall
		}
	}
	v, e := uniqueJSON([]byte(q.Get("variables")))
	if e != nil {
		return nil, errUnprovenXCall
	}
	vars, ok := v.(map[string]any)
	if !ok {
		return nil, errUnprovenXCall
	}
	if s.CursorFrom != nil {
		cursor, ok := vars["cursor"].(string)
		if !ok || cursor == "" || len(cursor) > 4096 {
			return nil, errUnprovenXCall
		}
		delete(vars, "cursor")
	}
	f, e := uniqueJSON([]byte(q.Get("features")))
	if e != nil || !reflect.DeepEqual(vars, s.Variables) || !reflect.DeepEqual(f, s.Features) {
		return nil, errUnprovenXCall
	}
	if s.FieldToggles != nil {
		f, e := uniqueJSON([]byte(q.Get("fieldToggles")))
		if e != nil || !reflect.DeepEqual(f, s.FieldToggles) {
			return nil, errUnprovenXCall
		}
	} else if _, present := q["fieldToggles"]; present {
		return nil, errUnprovenXCall
	}
	bound = true
	endBinding("success")
	if b.stageGap > 0 && b.warm != nil {
		if last := b.warm.lastReq.Load(); last > 0 {
			target := b.stageGap
			if half := b.stageGap / 2; half > 0 {
				target += time.Duration(rand.Int64N(int64(half) + 1))
			}
			if wait := target - time.Since(time.Unix(0, last)); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-r.Context().Done():
					timer.Stop()
					return nil, r.Context().Err()
				case <-timer.C:
				}
			}
		}
	}
	b.sent++
	if b.warm != nil {
		b.warm.servedReads.Add(1)
		b.warm.lastReq.Store(time.Now().UnixNano())
	}
	r = r.WithContext(withXExchange(r.Context(), exchange))
	response, e := b.proof.RoundTrip(r)
	if e == nil {
		b.next++
		b.answer = tapXAnswer(s.Operation, response)
	}
	return response, e
}

func (b *xBinding) lastVerdict() xVerdict {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.answer.verdict()
}

func (b *xBinding) idle() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sent == b.next
}

func (b *xBinding) proven() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.next
}

func (b *xBinding) wasStale() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.stale
}

type xConstruction struct {
	done       atomic.Bool
	replay     *xValidation
	revalidate bool

	asked    atomic.Bool
	mu       sync.Mutex
	served   map[string]bool
	captured xValidation
}

type xConstructionKey struct{}

func withXConstruction(ctx context.Context, c *xConstruction) context.Context {
	return context.WithValue(ctx, xConstructionKey{}, c)
}
func xConstructionFrom(ctx context.Context) *xConstruction {
	c, _ := ctx.Value(xConstructionKey{}).(*xConstruction)
	return c
}

func (c *xConstruction) roundTrip(base http.RoundTripper, r *http.Request) (*http.Response, error) {
	if r.URL.Host == "x.com" && strings.HasPrefix(r.URL.Path, "/i/api/") {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/i/api/graphql/"), "/")
		if len(parts) != 2 || parts[1] != "Viewer" && parts[1] != "UserByRestId" {
			return nil, errUnprovenXCall
		}
		op := parts[1]
		c.mu.Lock()
		if c.served == nil {
			c.served = map[string]bool{}
		}
		repeated := c.served[op]
		c.served[op] = true
		c.mu.Unlock()
		if repeated {
			return nil, errUnprovenXCall
		}
		if c.replay != nil && !(c.revalidate && op == "Viewer") {
			return c.replay.answer(op).response(r), nil
		}
		c.asked.Store(true)
		response, err := base.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		if c.replay == nil {
			c.captured.capture(op, response)
		}
		return response, nil
	}
	if r.URL.Host == "x.com" || r.URL.Host == "abs.twimg.com" {
		return base.RoundTrip(r)
	}
	return nil, errUnprovenXCall
}

type xValidation struct {
	mu           sync.Mutex
	viewer, user xAnswer
}

const xAnswerLimit = 1 << 20

type xAnswer struct {
	status      int
	contentType string
	body        []byte
	complete    bool
}

func (v *xValidation) answer(op string) xAnswer {
	v.mu.Lock()
	defer v.mu.Unlock()
	if op == "Viewer" {
		return v.viewer
	}
	return v.user
}

func (v *xValidation) complete() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.viewer.complete && v.user.complete
}

func (v *xValidation) capture(op string, response *http.Response) {
	rec := &xRecorder{ReadCloser: response.Body, limit: xAnswerLimit}
	rec.onClose = func(body []byte, ok bool) {
		v.mu.Lock()
		defer v.mu.Unlock()
		a := xAnswer{status: response.StatusCode, contentType: response.Header.Get("Content-Type"), body: body, complete: ok}
		if op == "Viewer" {
			v.viewer = a
		} else {
			v.user = a
		}
	}
	response.Body = rec
}

func (a xAnswer) response(r *http.Request) *http.Response {
	h := http.Header{}
	if a.contentType != "" {
		h.Set("Content-Type", a.contentType)
	}
	return &http.Response{Status: fmt.Sprintf("%d %s", a.status, http.StatusText(a.status)), StatusCode: a.status, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: h, Body: io.NopCloser(bytes.NewReader(a.body)), ContentLength: int64(len(a.body)), Request: r}
}

type xRecorder struct {
	io.ReadCloser
	limit   int
	buf     bytes.Buffer
	eof     bool
	over    bool
	once    sync.Once
	onClose func(body []byte, ok bool)
}

func (r *xRecorder) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		if r.buf.Len()+n > r.limit {
			r.over = true
		} else {
			r.buf.Write(p[:n])
		}
	}
	if err == io.EOF {
		r.eof = true
	}
	return n, err
}

func (r *xRecorder) Close() error {
	err := r.ReadCloser.Close()
	r.once.Do(func() { r.onClose(r.buf.Bytes(), r.eof && !r.over) })
	return err
}
