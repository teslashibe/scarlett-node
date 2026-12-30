package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/diagnostics"
)

type Web struct {
	Config   config.Config
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error)
	Egress   *WebEgress

	Browser BrowserTier

	busyWait func(try int) time.Duration

	hopTime time.Duration

	Upload func(ctx context.Context, jobID string, manifest coordinator.BrowserResult, gzipPath string, report time.Time) error
}

type WebReport struct {
	Code          string
	Stage         string
	ObservedBytes int64
}

const (
	webRelayPolicy   = "web-relay-v1"
	webBrowserPolicy = "web-browser-v1"
)

const (
	maxWebRedirects = 5

	maxWebResponseBytes = coordinator.PageMax
	maxWebHeaderValue   = 512
	maxWebPayloadBytes  = 65536

	webReportMargin = 10 * time.Second

	webHopLimit = 280 * time.Second

	webLookupLimit = 5 * time.Second
)

func ReportMargin(service string) time.Duration {
	if service == "x_read" || service == "reddit_read" {
		return xReportMargin
	}
	return webReportMargin
}

var webBusyBackoff = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second}

var webHeaderOrder = []string{"user-agent", "accept", "accept-language"}

var webBrowserHeaders = []webHeader{
	{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
	{"accept-language", "en-US,en;q=0.9"},
}

var webNodeHeaderNames = []string{"user-agent", "cookie"}

type webHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type webPlan struct {
	Type             string      `json:"type"`
	ProofMode        string      `json:"proof_mode"`
	ProofPolicy      string      `json:"proof_policy"`
	URL              string      `json:"url"`
	MaxRedirects     int         `json:"max_redirects"`
	MaxResponseBytes int         `json:"max_response_bytes"`
	Headers          []webHeader `json:"headers"`
	NodeHeaders      []string    `json:"node_headers,omitempty"`

	raw json.RawMessage
}

func WebOfferServable(c config.Config, l coordinator.Lease, browser BrowserTier) bool {
	var plan struct {
		ProofMode   string `json:"proof_mode"`
		ProofPolicy string `json:"proof_policy"`
	}
	if len(l.WebPayload) == 0 || len(l.WebPayload) > maxWebPayloadBytes || json.Unmarshal(l.WebPayload, &plan) != nil || l.WebRequest == nil || plan.ProofMode != "relay" || RelayPaused() {
		return false
	}
	ready := c.WebBrowser && browser != nil && browser.Status().Ready
	switch {
	case l.WebRequest.Mode == "" && plan.ProofPolicy == webRelayPolicy:
		if l.WebPrewarmBrowser && ready {
			go browser.Prewarm()
		}
		return true
	case l.WebRequest.Mode == "browser" && plan.ProofPolicy == webBrowserPolicy && !l.WebPrewarmBrowser && ready:
		go browser.Prewarm()
		return true
	}
	return false
}

func decodeWebPlan(raw []byte) (webPlan, bool) {
	var plan webPlan
	if len(raw) == 0 || len(raw) > maxWebPayloadBytes {
		return plan, false
	}
	value, err := uniqueJSON(raw)
	fields, ok := value.(map[string]any)
	if err != nil || !ok || len(fields) != 7 && len(fields) != 8 {
		return plan, false
	}
	if _, present := fields["node_headers"]; present != (len(fields) == 8) {
		return plan, false
	}
	if _, ok := fields["headers"].([]any); !ok {
		return plan, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&plan) != nil || d.Decode(new(any)) != io.EOF {
		return plan, false
	}
	for _, header := range fields["headers"].([]any) {
		if h, ok := header.(map[string]any); !ok || len(h) != 2 {
			return plan, false
		}
	}
	if plan.Type != "web.fetch" || plan.ProofMode != "relay" || plan.MaxRedirects < 0 || plan.MaxRedirects > maxWebRedirects || plan.MaxResponseBytes != maxWebResponseBytes || len(plan.Headers) > len(webHeaderOrder) {
		return plan, false
	}
	switch plan.ProofPolicy {
	case webRelayPolicy:
		if len(fields) != 7 {
			return plan, false
		}
	case webBrowserPolicy:

		if len(fields) != 8 || !slices.Equal(plan.Headers, webBrowserHeaders) || !slices.Equal(plan.NodeHeaders, webNodeHeaderNames) || plan.MaxRedirects != maxWebRedirects {
			return plan, false
		}
	default:
		return plan, false
	}
	next := 0
	for _, h := range plan.Headers {
		at := -1
		for i := next; i < len(webHeaderOrder); i++ {
			if webHeaderOrder[i] == h.Name {
				at = i
			}
		}
		if at < 0 || !webHeaderValue(h.Value) {
			return plan, false
		}
		next = at + 1
	}
	if len(plan.URL) > maxWebURLBytes || !strings.HasPrefix(plan.URL, "https://") {
		return plan, false
	}
	plan.raw = raw
	return plan, true
}

func webURLAllowed(url string) bool {
	canonical, _, err := canonicalWebURL(url)
	return err == nil && canonical == url
}

func webHeaderValue(v string) bool {
	if len(v) < 1 || len(v) > maxWebHeaderValue || v[0] == ' ' || v[len(v)-1] == ' ' {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

func validateWebLease(c config.Config, l coordinator.Lease) (webPlan, time.Time, string) {
	var plan webPlan
	request, err := json.Marshal(l.WebRequest)
	if err != nil || l.WebRequest == nil || l.WebRequest.Operation != "scrape" || l.ServiceType != "web" || l.Version != coordinator.Version || l.JobID == "" || l.SignedJobID == "" || l.Attempt == "" || l.Fence == "" || l.Profile != c.Profile || SHA(string(request)) != l.InputSHA256 || len(request) > c.MaxInputBytes || l.XRequest != nil || len(l.XPayload) != 0 || l.RedditRequest != nil || len(l.RedditPayload) != 0 || len(l.VerifierToken) != 64 || !isHex(l.VerifierToken) {
		return plan, time.Time{}, "invalid_lease"
	}
	plan, ok := decodeWebPlan(l.WebPayload)
	if !ok || plan.URL != l.WebRequest.URL || RelayHalted() {
		return plan, time.Time{}, "invalid_lease"
	}

	browser := l.WebRequest.Mode == "browser"
	if l.WebRequest.Mode != "" && !browser || browser != (plan.ProofPolicy == webBrowserPolicy) || browser != (l.WebRequest.Browser != nil) || browser && l.WebPrewarmBrowser || browser && !validWebBrowser(*l.WebRequest.Browser) {
		return plan, time.Time{}, "invalid_lease"
	}

	if !webURLAllowed(plan.URL) {
		return plan, time.Time{}, "web_egress_denied"
	}
	now := time.Now()
	deadline := l.LeaseDeadline
	if !deadline.After(now) || !l.SettlementDeadline.After(now) {
		return plan, time.Time{}, "expired"
	}
	if l.SettlementDeadline.Before(deadline) {
		deadline = l.SettlementDeadline
	}
	deadline = deadline.Add(-webReportMargin)
	if !deadline.After(now) {
		return plan, time.Time{}, "expired"
	}
	return plan, deadline, ""
}

func validWebBrowser(b coordinator.WebBrowser) bool {
	if b.Wait != "load" && b.Wait != "networkidle" || b.WaitMS < 0 || b.WaitMS > 15000 || b.TimeoutMS < 5000 || b.TimeoutMS > 45000 || len(b.WaitSelector) > 256 {
		return false
	}
	for i := 0; i < len(b.WaitSelector); i++ {
		if b.WaitSelector[i] < 0x20 || b.WaitSelector[i] > 0x7e {
			return false
		}
	}
	return true
}

func (w Web) Run(ctx context.Context, l coordinator.Lease) string {
	return w.Report(ctx, l).Code
}

func (w Web) Report(ctx context.Context, l coordinator.Lease) WebReport {
	plan, deadline, code := validateWebLease(w.Config, l)

	if code == "" && !RelayRestUntil().IsZero() {
		code = "service_unavailable"
	}
	if code != "" {
		w.observePage(code, false)
		return WebReport{Code: code}
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var report WebReport
	if l.WebRequest.Mode == "browser" {
		report = w.runBrowser(ctx, l, plan, deadline)
	} else {
		code, _ = w.relay(ctx, plan, l.VerifierToken, nil)
		report = wireReport(code)
	}

	w.observePage(report.Code, errors.Is(ctx.Err(), context.DeadlineExceeded))
	return report
}

func (w Web) observePage(code string, timedOut bool) {
	if o := w.Config.WebObserver; o != nil {
		o.Done(code, timedOut)
	}
}

func (w Web) observeHop(ctx context.Context, code string, started time.Time) {
	o := w.Config.WebObserver
	if o == nil {
		return
	}
	wall := time.Since(started)
	timedOut := false
	switch code {
	case "", "verifier_busy", "relay_misuse", "prover_error", "page_too_large":
	default:
		budget := webTimeoutWall
		if deadline, ok := ctx.Deadline(); ok {
			budget = min(budget, deadline.Sub(started))
		}
		timedOut = !errors.Is(ctx.Err(), context.Canceled) && (errors.Is(ctx.Err(), context.DeadlineExceeded) || wall >= budget)
	}
	o.Hop(code, wall, timedOut)
}

func wireReport(code string) WebReport {
	if code == "page_too_large" {
		return WebReport{Code: code, Stage: "wire", ObservedBytes: maxWebResponseBytes + 1}
	}
	return WebReport{Code: code}
}

func (w Web) hopLimit() time.Duration {
	if w.hopTime > 0 {
		return w.hopTime
	}
	return webHopLimit
}

func (w Web) egress() *WebEgress {
	if w.Egress == nil {
		return defaultWebEgress
	}
	return w.Egress
}

func (w Web) resolver() func(context.Context, string) ([]netip.Addr, error) {
	if w.Resolver == nil {
		return func(ctx context.Context, host string) ([]netip.Addr, error) {
			return netResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	return w.Resolver
}

func (w Web) relay(ctx context.Context, plan webPlan, token string, nodeHeaders func(hopURL string) *webNodeHeaders) (string, int) {
	resolve, egress := w.resolver(), w.egress()
	target := plan.URL
	for hop := 0; hop <= plan.MaxRedirects; hop++ {
		hopCtx := withXExchange(ctx, hop+1)
		end := diagnostics.Start(hopCtx, "page_wall", hop+1)
		var headers *webNodeHeaders
		if nodeHeaders != nil {
			headers = nodeHeaders(target)
		}
		outcome := w.hop(hopCtx, plan, token, hop, target, resolve, egress, headers)
		end(webDiagnosticOutcome(hopCtx, outcome.code))
		if outcome.code != "" {
			if hop > 0 && outcome.code != "relay_misuse" {
				return "", hop
			}
			return outcome.code, hop
		}
		if outcome.final {
			return "", hop + 1
		}
		target = outcome.next
	}

	return "", plan.MaxRedirects + 1
}

func webDiagnosticOutcome(ctx context.Context, code string) string {
	if ctx.Err() != nil {
		return "cancelled"
	}
	if code == "" {
		return "success"
	}
	return code
}

type webHopOutcome struct {
	code  string
	final bool
	next  string
}

func (w Web) hop(ctx context.Context, plan webPlan, token string, hop int, target string, resolve func(context.Context, string) ([]netip.Addr, error), egress *WebEgress, headers *webNodeHeaders) webHopOutcome {
	if ctx.Err() != nil {
		return webHopOutcome{code: "expired"}
	}
	canonical, host, err := canonicalWebURL(target)
	if err != nil || canonical != target {
		return webHopOutcome{code: "web_egress_denied"}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, webLookupLimit)
	addrs, err := resolve(lookupCtx, host)
	cancel()
	if ctx.Err() != nil {
		return webHopOutcome{code: "expired"}
	}
	if err != nil || len(addrs) == 0 {
		return webHopOutcome{code: "web_dns_failed"}
	}
	addr, ok := egress.pickWebAddr(ctx, addrs)
	if !ok {
		return webHopOutcome{code: "web_egress_denied"}
	}
	for try := 0; ; try++ {
		started := time.Now()
		outcome := w.prove(ctx, plan, token, hop, canonical, addr, headers)
		w.observeHop(ctx, outcome.code, started)
		if outcome.code != "verifier_busy" {
			return outcome
		}

		wait := webBusyBackoff[min(try, len(webBusyBackoff)-1)]
		if w.busyWait != nil {
			wait = w.busyWait(try)
		}
		deadline, _ := ctx.Deadline()
		if time.Until(deadline)-wait < time.Second {
			return webHopOutcome{code: "web_fetch_failed"}
		}
		end := diagnostics.Start(ctx, "verifier_busy_wait", hop+1)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			end("cancelled")
			return webHopOutcome{code: "expired"}
		case <-timer.C:
			end("verifier_busy")
		}

		if time.Until(deadline) < time.Second {
			return webHopOutcome{code: "web_fetch_failed"}
		}
	}
}

var errWebSummary = errors.New("unexpected relay-web summary")
