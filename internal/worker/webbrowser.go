package worker

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/diagnostics"
)

type BrowserTier interface {
	Status() BrowserStatus

	Prewarm()

	Fetch(ctx context.Context, req BrowserFetchRequest) (BrowserFetchResult, error)
}

var ErrBrowserUnavailable = errors.New("browser tier unavailable")

type BrowserStatus struct {
	Ready    bool
	Reason   string
	Capacity int

	Version, Engine, UserAgent string

	KillBytes int64

	Solvers []string
}

type BrowserFetchRequest struct {
	URL            string `json:"url"`
	Wait           string `json:"wait"`
	WaitMS         int    `json:"wait_ms"`
	WaitSelector   string `json:"wait_selector"`
	TimeoutMS      int    `json:"timeout_ms"`
	BlockResources bool   `json:"block_resources"`
	SolveChallenge bool   `json:"solve_challenge"`
}

type BrowserFetchResult struct {
	Outcome string `json:"outcome"`

	Error          string      `json:"error"`
	FinalURL       string      `json:"final_url"`
	StatusCode     int         `json:"status_code"`
	Headers        [][2]string `json:"headers"`
	SetCookieNames []string    `json:"set_cookie_names"`
	ContentType    string      `json:"content_type"`

	HTMLPath      string                        `json:"html_path"`
	HTMLBytes     int64                         `json:"html_bytes"`
	HTMLSHA256    string                        `json:"html_sha256"`
	TreePeakBytes int64                         `json:"tree_peak_bytes"`
	Cookies       []BrowserCookie               `json:"cookies"`
	Challenge     string                        `json:"challenge"`
	Redirects     []coordinator.BrowserRedirect `json:"redirects"`
	StartedAtMS   int64                         `json:"started_at_ms"`

	Solver string `json:"solver"`
}

const (
	BrowserErrorTooLarge = "too_large"
	BrowserErrorMemory   = "memory"
)

const (
	webRefetchReserve = 15 * time.Second

	webBrowserMinBudget = 5 * time.Second

	webBrowserOverrun = time.Second

	webBrowserSettle   = 2 * time.Second
	maxBrowserFinalURL = 2048
)

const (
	maxBrowserHeaders     = 128
	maxBrowserHeaderName  = 64
	maxBrowserHeaderValue = 4096
	maxBrowserHeaderTotal = 65536
	maxBrowserCookieNames = 50
	maxBrowserRedirects   = 20
	maxBrowserRedirectURL = 2048
	maxBrowserContentType = 1024
)

func (w Web) runBrowser(ctx context.Context, l coordinator.Lease, plan webPlan, report time.Time) WebReport {
	opts := *l.WebRequest.Browser
	budget := min(time.Duration(opts.TimeoutMS)*time.Millisecond, time.Until(report.Add(-webRefetchReserve)))
	if budget < webBrowserMinBudget {
		return WebReport{Code: "expired"}
	}

	_, host, err := canonicalWebURL(plan.URL)
	if err != nil {
		return WebReport{Code: "web_egress_denied"}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, webLookupLimit)
	addrs, err := w.resolver()(lookupCtx, host)
	cancel()
	if ctx.Err() != nil {
		return WebReport{Code: "expired"}
	}
	if err != nil || len(addrs) == 0 {
		return WebReport{Code: "web_dns_failed"}
	}
	if _, ok := w.egress().pickWebAddr(ctx, addrs); !ok {
		return WebReport{Code: "web_egress_denied"}
	}
	if w.Browser == nil {
		return WebReport{Code: "web_browser_unavailable"}
	}
	status := w.Browser.Status()
	if !status.Ready || status.UserAgent == "" {
		return WebReport{Code: "web_browser_unavailable"}
	}

	started := time.Now()
	fetchCtx, cancel := context.WithTimeout(ctx, budget+webBrowserOverrun)
	end := diagnostics.Start(ctx, "browser_fetch", 0)
	res, err := w.Browser.Fetch(fetchCtx, BrowserFetchRequest{URL: plan.URL, Wait: opts.Wait, WaitMS: opts.WaitMS, WaitSelector: opts.WaitSelector, TimeoutMS: int(budget.Milliseconds()), BlockResources: opts.BlockResources, SolveChallenge: opts.SolveChallenge})
	cancel()
	duration := time.Since(started)
	if err != nil {
		removeDOM(res.HTMLPath)
		res = BrowserFetchResult{}
	}
	if errors.Is(err, ErrBrowserUnavailable) {
		end("web_browser_unavailable")
		return WebReport{Code: "web_browser_unavailable"}
	}
	browserCode := ""
	if err != nil || res.Outcome != "ok" {
		browserCode = "web_browser_failed"
	}
	end(webDiagnosticOutcome(ctx, browserCode))

	dom := ""
	switch {
	case browserCode == "" && res.HTMLPath != "" && res.HTMLBytes >= 0 && res.HTMLBytes <= coordinator.MaxBrowserHTMLBytes:
		dom = coordinator.DOMOK
	case browserCode == "":

		browserCode = "web_browser_failed"
	case err == nil && res.Error == BrowserErrorTooLarge && res.HTMLBytes > coordinator.MaxBrowserHTMLBytes:
		dom = coordinator.DOMTooLarge
	case err == nil && res.Error == BrowserErrorMemory && res.TreePeakBytes > 0:
		dom = coordinator.DOMMemory
	}

	upload := dom == coordinator.DOMMemory || dom != "" && res.StatusCode >= 100 && res.StatusCode <= 999
	if dom != "" && dom != coordinator.DOMMemory && !browserFinalURLAllowed(res.FinalURL) {
		upload = false
		if dom == coordinator.DOMOK {
			browserCode = "web_browser_failed"
		}
	}

	refetch := res.Challenge != "unsolved" && res.StatusCode != http.StatusTooManyRequests

	var (
		mu          sync.Mutex
		stored      bool
		refetchCode string
		verified    int
		wg          sync.WaitGroup
	)
	if upload {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok := w.uploadBrowserResult(ctx, l, res, dom, status, started, duration, report)
			mu.Lock()
			stored = ok
			mu.Unlock()
		}()
	} else {
		removeDOM(res.HTMLPath)
	}
	if refetch {
		cookies := res.Cookies
		userAgent := status.UserAgent
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, hops := w.relay(ctx, plan, l.VerifierToken, func(hopURL string) *webNodeHeaders {
				return &webNodeHeaders{UserAgent: userAgent, Cookie: CookieHeader(cookies, hopURL, time.Now())}
			})
			mu.Lock()
			refetchCode, verified = code, hops
			mu.Unlock()
		}()
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		select {
		case <-done:
		case <-time.After(webBrowserSettle):
		}
	}
	mu.Lock()
	defer mu.Unlock()
	switch {
	case refetchCode == "relay_misuse":
		return WebReport{Code: refetchCode}
	case stored || verified > 0:
		return WebReport{}
	case dom == coordinator.DOMTooLarge:
		return WebReport{Code: "page_too_large", Stage: "dom", ObservedBytes: res.HTMLBytes}
	case refetch && refetchCode == "page_too_large":
		return wireReport(refetchCode)
	case browserCode != "":
		return WebReport{Code: browserCode}
	case refetch && refetchCode != "":
		return wireReport(refetchCode)
	case ctx.Err() != nil:
		return WebReport{Code: "expired"}
	}
	return WebReport{Code: "web_browser_failed"}
}

func removeDOM(path string) {
	if path != "" {
		_ = os.Remove(path)
		_ = os.Remove(path + ".gz")
	}
}

func (w Web) uploadBrowserResult(ctx context.Context, l coordinator.Lease, res BrowserFetchResult, dom string, status BrowserStatus, started time.Time, duration time.Duration, report time.Time) bool {
	defer removeDOM(res.HTMLPath)
	if w.Upload == nil {
		return false
	}
	end := diagnostics.Start(ctx, "browser_upload", 0)
	result := coordinator.BrowserResult{
		Version: coordinator.Version, Attempt: l.Attempt, Fence: l.Fence, RequestSHA256: l.RequestSHA256, URL: l.WebRequest.URL,
		FinalURL: res.FinalURL, StatusCode: res.StatusCode, Headers: browserHeaders(res.Headers), SetCookieNames: browserCookieNames(res.SetCookieNames),
		ContentType: browserContentType(res.ContentType), DOM: dom, Challenge: res.Challenge, TreePeakBytes: max(res.TreePeakBytes, 0),
		Redirects: browserRedirects(res.Redirects), Browser: coordinator.BrowserInfo{Engine: status.Engine, Version: status.Version, UserAgent: status.UserAgent},

		StartedAtMS: started.UnixMilli(), DurationMS: duration.Milliseconds(),
	}
	if result.Challenge != "solved" && result.Challenge != "unsolved" {
		result.Challenge = "none"
	}
	if res.Solver == "used" || res.Solver == "needed" {
		result.Solver = res.Solver
	}
	gzipPath := ""
	var err error
	switch dom {
	case coordinator.DOMOK:
		gzipPath = res.HTMLPath + ".gz"
		var up coordinator.BrowserUpload
		up, err = coordinator.PrepareBrowserUpload(res.HTMLPath, gzipPath)
		if err == nil && (up.HTMLBytes != res.HTMLBytes || up.HTMLSHA256 != res.HTMLSHA256) {
			err = errors.New("browser DOM changed")
		}
		result.HTMLBytes, result.HTMLSHA256, result.GzipBytes, result.UploadSHA256, result.Parts = up.HTMLBytes, up.HTMLSHA256, up.GzipBytes, up.UploadSHA256, up.Parts
	case coordinator.DOMTooLarge:
		result.HTMLBytes = res.HTMLBytes
	case coordinator.DOMMemory:

		result.FinalURL, result.StatusCode, result.Headers, result.SetCookieNames = "", 0, nil, nil
		result.ContentType, result.Challenge, result.Redirects, result.Solver = "", "none", nil, ""
	}
	if err == nil {
		err = w.Upload(ctx, l.JobID, result, gzipPath, report)
	}
	if err != nil {
		end(webDiagnosticOutcome(ctx, "web_browser_failed"))
		return false
	}
	end("success")
	return true
}

func browserFinalURLAllowed(raw string) bool {
	if len(raw) > maxBrowserFinalURL || !printableASCII(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.Opaque != "" || u.User != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	return host != "" && !webHostUnder(host, webXHosts)
}

func browserHeaders(in [][2]string) [][2]string {
	out := [][2]string{}
	total := 0
	for _, h := range in {
		name, value := strings.ToLower(h[0]), h[1]
		if len(out) == maxBrowserHeaders || name == "set-cookie" || name == "cookie" || len(name) > maxBrowserHeaderName || !validCookieName(name) || len(value) > maxBrowserHeaderValue || !printableASCII(value) || total+len(name)+len(value) > maxBrowserHeaderTotal {
			continue
		}
		out = append(out, [2]string{name, value})
		total += len(name) + len(value)
	}
	return out
}

func browserCookieNames(in []string) []string {
	out := []string{}
	for _, name := range in {
		if len(out) < maxBrowserCookieNames && validCookieName(name) {
			out = append(out, name)
		}
	}
	return out
}

func browserRedirects(in []coordinator.BrowserRedirect) []coordinator.BrowserRedirect {
	out := []coordinator.BrowserRedirect{}
	for _, r := range in {
		if len(out) < maxBrowserRedirects && len(r.URL) <= maxBrowserRedirectURL && browserFinalURLAllowed(r.URL) && r.StatusCode >= 100 && r.StatusCode <= 999 {
			out = append(out, r)
		}
	}
	return out
}

func browserContentType(s string) string {
	if len(s) > maxBrowserContentType || !printableASCII(s) {
		return ""
	}
	return s
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
