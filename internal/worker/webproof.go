package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/diagnostics"
	"github.com/teslashibe/scarlett-node/internal/process"
	"github.com/teslashibe/scarlett-node/internal/webproxy"
)

var netResolver = net.DefaultResolver

type webHopInput struct {
	Verifier         string `json:"verifier"`
	VerifierCA       string `json:"verifier_ca_file,omitempty"`
	PlaintextFixture bool   `json:"plaintext_fixture,omitempty"`

	Token         string          `json:"token,omitempty"`
	Predial       bool            `json:"predial,omitempty"`
	Hop           int             `json:"hop"`
	URL           string          `json:"url"`
	IP            string          `json:"ip"`
	Port          int             `json:"port"`
	Proxy         *webProxyInput  `json:"proxy,omitempty"`
	ProxyHostname bool            `json:"proxy_hostname,omitempty"`
	Payload       json.RawMessage `json:"payload"`
	TimeoutMS     int64           `json:"timeout_ms"`

	NodeHeaders *webNodeHeaders `json:"node_headers,omitempty"`
}

type webNodeHeaders struct {
	UserAgent string `json:"user_agent"`
	Cookie    string `json:"cookie,omitempty"`
}

func (webNodeHeaders) String() string   { return "web node headers [redacted]" }
func (webNodeHeaders) GoString() string { return "worker.webNodeHeaders{}" }

type webProxyInput struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Authorization string `json:"authorization,omitempty"`
}

func (w Web) setWebProxy(ctx context.Context, in *webHopInput) bool {
	p := w.Config.WebEgressProxy
	if p == nil {
		return true
	}
	if p.Second != nil {
		canonical, site, err := canonicalWebURL(in.URL)
		if err != nil || canonical != in.URL {
			return false
		}
		if webproxy.UseSecond(site) {
			p = p.Second
		}
	}
	host := p.Host
	if gateway := webproxy.Gateway(host); gateway != "" {
		lookup, cancel := context.WithTimeout(ctx, webLookupLimit)
		defer cancel()
		addrs, err := w.resolver()(lookup, gateway)
		if err != nil {
			return false
		}
		addr, ok := w.egress().pickWebAddr(lookup, addrs)
		if !ok || lookup.Err() != nil {
			return false
		}
		host, in.ProxyHostname = addr.String(), true
	}
	in.Proxy = &webProxyInput{Host: host, Port: p.Port, Authorization: p.Authorization}
	return true
}

const webErrorPrefix = "SCARLETT_WEB_ERROR="

const webHelperGrace = 3 * time.Second

var errWebHelperOverran = errors.New("web helper overran its hop time")

const (
	maxWebStdout = 64 << 10
	maxWebStderr = 16 << 10
)

func (w Web) prove(ctx context.Context, plan webPlan, token string, hop int, url string, addr netip.Addr, headers *webNodeHeaders) webHopOutcome {
	c := w.Config
	deadline, ok := ctx.Deadline()
	budget := min(w.hopLimit(), time.Until(deadline))
	if !ok || budget < time.Second {
		return webHopOutcome{code: "expired"}
	}
	exchange := hop + 1
	endEncode := diagnostics.Start(ctx, "request_encode", exchange)
	in := webHopInput{Verifier: c.Verifier, VerifierCA: c.VerifierCA, PlaintextFixture: c.VerifierPlaintextFixture, Token: token, Hop: hop, URL: url, IP: addr.String(), Port: 443, Payload: plan.raw, TimeoutMS: budget.Milliseconds(), NodeHeaders: headers}
	if !w.setWebProxy(ctx, &in) {
		endEncode("error")
		return webHopOutcome{code: "web_proxy_failed"}
	}
	input, err := json.Marshal(in)
	endEncode(diagnosticOutcome(ctx, err))
	if err != nil {
		return webHopOutcome{code: "prover_error"}
	}

	hopCtx, cancel := context.WithTimeoutCause(ctx, budget+webHelperGrace, errWebHelperOverran)
	defer cancel()
	observe, err := beginProofObservation(ctx)
	if err != nil {
		return webHopOutcome{code: "prover_error"}
	}
	var result webHelperResult
	defer func() { observe(result.summary(), result.err == nil) }()
	endHelper := diagnostics.Start(ctx, "helper_wall", exchange)
	result = w.runHelper(ctx, hopCtx, in, input)
	endHelper(diagnosticOutcome(ctx, result.err))
	return result.outcome(ctx, hopCtx, exchange, hop, url, plan.MaxRedirects)
}

func (w Web) runHelper(ctx, hopCtx context.Context, in webHopInput, input []byte) webHelperResult {
	if p := takeWebPredial(ctx, in); p != nil {
		if result, ok := p.finish(hopCtx, in.Token); ok {
			return result
		}
		daemonDetail("pre-dial of job %s ended before its token", p.job)
	}
	defer webHopBusy(w.Config)()
	if d := daemonFor(w.Config); d != nil {
		if result, ok := d.run(hopCtx, in); ok {
			return result
		}
	}
	daemonDetail("hop %d runs one-shot", in.Hop)
	return runRelayWeb(hopCtx, w.Config.Prover, input)
}

type webHelperResult struct {
	stdout  []byte
	dropped bool
	stderr  string

	err error

	fromDaemon  bool
	class       string
	cause       string
	diagnostics json.RawMessage
}

func (r webHelperResult) summary() []byte {
	if r.err != nil {
		return nil
	}
	return r.stdout
}

func (r webHelperResult) outcome(ctx, hopCtx context.Context, exchange, hop int, url string, maxRedirects int) webHopOutcome {
	if r.fromDaemon {
		if r.err != nil {
			if len(r.diagnostics) > 0 {
				diagnostics.AddHelper(ctx, exchange, r.diagnostics)
			}
			return webHopOutcome{code: webFailureCode(ctx, r.cause, r.class)}
		}
	} else {
		helperStderr(ctx, exchange, r.stderr)
		if r.err != nil {
			return webHopOutcome{code: webHelperFailure(ctx, hopCtx, r.err, r.stderr)}
		}
	}
	helperDiagnostics(ctx, exchange, r.stdout)
	endDecode := diagnostics.Start(ctx, "helper_stdout_decode", exchange)
	outcome, err := parseWebSummary(r.stdout, r.dropped, hop, url, maxRedirects)
	endDecode(diagnosticOutcome(ctx, err))
	if err != nil {
		return webHopOutcome{code: "web_fetch_failed"}
	}
	return outcome
}

func runRelayWeb(hopCtx context.Context, prover string, input []byte) webHelperResult {
	cmd := exec.CommandContext(hopCtx, prover, "relay-web")
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr limitedBuffer
	stdout.max, stderr.max = maxWebStdout, maxWebStderr
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := process.Run(cmd)
	return webHelperResult{stdout: stdout.Bytes(), dropped: stdout.dropped, stderr: stderr.String(), err: err}
}

func webHelperFailure(ctx, hopCtx context.Context, err error, stderr string) string {
	if code, ok := webRelayVerdict(stderr); ok {
		return code
	}
	if ctx.Err() != nil {
		return "expired"
	}
	var exit *exec.ExitError
	if hopCtx.Err() == nil && !errors.As(err, &exit) {

		return "prover_error"
	}
	return webFailureCode(ctx, "", webErrorClass(stderr))
}

func webRelayVerdict(cause string) (string, bool) {
	switch misuse, unopened := relayVerdict(cause); {
	case misuse:
		HaltRelay(relayMisuseMarker)
		return "relay_misuse", true
	case unopened:
		noteRelayUnopened()
		return "execution_uncertain", true
	}
	return "", false
}

func webFailureCode(ctx context.Context, cause, class string) string {
	if code, ok := webRelayVerdict(cause); ok {
		return code
	}
	if ctx.Err() != nil {
		return "expired"
	}
	switch class {
	case "connect_failed":
		return "web_connect_failed"
	case "proxy_failed":
		return "web_proxy_failed"
	case "verifier_busy":

		return "verifier_busy"
	case "page_too_large":
		return "page_too_large"
	}
	return "web_fetch_failed"
}

type WebPredial struct {
	job, attempt, fence string
	started             chan struct{}
	stop                context.CancelFunc
	idle                func()

	mu   sync.Mutex
	in   webHopInput
	run  predialRun
	used bool
}

type predialRun interface {
	finish(hopCtx context.Context, token string) (webHelperResult, bool)

	cancel()
}

type webPredialKey struct{}

func (w Web) StartPredial(ctx context.Context, l coordinator.Lease) *WebPredial {
	c := w.Config
	if c.Executor != config.ExecutorServices || !c.Enabled("web") || l.ServiceType != "web" || !l.AcceptanceRequired || l.VerifierToken != "" || l.WebRequest == nil || l.WebRequest.Mode != "" || RelayPaused() {
		return nil
	}
	plan, ok := decodeWebPlan(l.WebPayload)
	if !ok || plan.ProofPolicy != webRelayPolicy || plan.URL != l.WebRequest.URL || !webURLAllowed(plan.URL) {
		return nil
	}
	deadline := l.LeaseDeadline
	if l.SettlementDeadline.Before(deadline) {
		deadline = l.SettlementDeadline
	}
	deadline = deadline.Add(-webReportMargin)
	if time.Until(deadline) < 2*time.Second {
		return nil
	}
	ctx, stop := context.WithDeadline(ctx, deadline.Add(time.Second))
	p := &WebPredial{job: l.JobID, attempt: l.Attempt, fence: l.Fence, started: make(chan struct{}), stop: stop, idle: webHopBusy(c)}
	go p.start(ctx, w, plan, deadline)
	return p
}

func (p *WebPredial) start(ctx context.Context, w Web, plan webPlan, deadline time.Time) {
	defer close(p.started)
	c := w.Config
	canonical, host, err := canonicalWebURL(plan.URL)
	if err != nil || canonical != plan.URL {
		return
	}
	lookupCtx, cancel := context.WithTimeout(ctx, webLookupLimit)
	addrs, err := w.resolver()(lookupCtx, host)
	cancel()
	if err != nil || len(addrs) == 0 {
		return
	}
	addr, ok := w.egress().pickWebAddr(ctx, addrs)
	budget := min(w.hopLimit(), time.Until(deadline))
	if !ok || budget < time.Second {
		return
	}
	in := webHopInput{Verifier: c.Verifier, VerifierCA: c.VerifierCA, PlaintextFixture: c.VerifierPlaintextFixture, Hop: 0, URL: plan.URL, IP: addr.String(), Port: 443, Payload: plan.raw, TimeoutMS: budget.Milliseconds()}
	if !w.setWebProxy(ctx, &in) {
		return
	}
	var run predialRun
	if d := daemonFor(c); d != nil {
		if h, err := d.startHop(in); err == nil {
			run = &daemonPredial{d: d, h: h}
			daemonDetail("hop %s: pre-dial of job %s", h.id, p.job)
		}
	}
	if run == nil {
		if oneShot := startOneShotPredial(ctx, c.Prover, in); oneShot != nil {
			run = oneShot
			daemonDetail("pre-dial of job %s runs one-shot", p.job)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used {

		if run != nil {
			run.cancel()
		}
		return
	}
	p.in, p.run = in, run
}

func (p *WebPredial) Accepted(ctx context.Context, l coordinator.Lease) context.Context {
	if p == nil {
		return ctx
	}
	if l.JobID != p.job || l.Attempt != p.attempt || l.Fence != p.fence {
		p.Cancel()
		return ctx
	}
	return context.WithValue(ctx, webPredialKey{}, p)
}

func (p *WebPredial) Cancel() {
	if p == nil {
		return
	}
	p.mu.Lock()
	already := p.used
	p.used = true
	run := p.run
	p.mu.Unlock()
	if already {
		return
	}
	if run != nil {
		run.cancel()
	}
	p.idle()
	time.AfterFunc(5*time.Second, p.stop)
}

func takeWebPredial(ctx context.Context, in webHopInput) *WebPredial {
	p, _ := ctx.Value(webPredialKey{}).(*WebPredial)
	if p == nil {
		return nil
	}
	select {
	case <-p.started:
	case <-ctx.Done():
		p.Cancel()
		return nil
	}
	p.mu.Lock()
	usable := !p.used && p.run != nil && in.Hop == 0 && in.NodeHeaders == nil && sameHop(p.in, in)
	if usable {
		p.used = true
	}
	if webDaemonVerbose {
		daemonDetail("pre-dial of job %s for hop %d: usable %v (started %v, same hop %v)", p.job, in.Hop, usable, p.run != nil, in.Hop == 0 && sameHop(p.in, in))
	}
	p.mu.Unlock()
	if !usable {
		p.Cancel()
		return nil
	}
	return p
}

func sameHop(started, hop webHopInput) bool {
	started.Token, started.TimeoutMS, hop.TimeoutMS = hop.Token, 0, 0
	a, errA := json.Marshal(started)
	b, errB := json.Marshal(hop)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

func (p *WebPredial) finish(hopCtx context.Context, token string) (webHelperResult, bool) {
	defer p.idle()

	defer p.stop()
	return p.run.finish(hopCtx, token)
}

type daemonPredial struct {
	d *webDaemon
	h *daemonHop
}

func (r *daemonPredial) finish(hopCtx context.Context, token string) (webHelperResult, bool) {
	if r.d.token(r.h, token) != nil {

		r.d.forget(r.h.id)
		return webHelperResult{}, false
	}
	return daemonResult(r.d.wait(hopCtx, r.h))
}

func (r *daemonPredial) cancel() {
	r.d.cancel(r.h)
}

type oneShotPredial struct {
	stdin  io.WriteCloser
	exited chan struct{}
	err    error
	kill   context.CancelFunc
	stdout limitedBuffer
	stderr limitedBuffer
}

func startOneShotPredial(ctx context.Context, prover string, in webHopInput) *oneShotPredial {
	in.Predial = true
	line, err := json.Marshal(in)
	if err != nil {
		return nil
	}
	ctx, kill := context.WithCancel(ctx)
	o := &oneShotPredial{exited: make(chan struct{}), kill: kill}
	o.stdout.max, o.stderr.max = maxWebStdout, maxWebStderr
	cmd := exec.CommandContext(ctx, prover, "relay-web")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		kill()
		return nil
	}
	o.stdin = stdin
	cmd.Stdout, cmd.Stderr = &o.stdout, &o.stderr
	go func() {
		o.err = process.Run(cmd)
		close(o.exited)
	}()
	if _, err := stdin.Write(append(line, '\n')); err != nil {
		o.cancel()
		return nil
	}
	return o
}

func (o *oneShotPredial) finish(hopCtx context.Context, token string) (webHelperResult, bool) {
	select {
	case <-o.exited:

		return webHelperResult{}, false
	default:
	}
	line, _ := json.Marshal(struct {
		Token string `json:"token"`
	}{token})
	if _, err := o.stdin.Write(append(line, '\n')); err != nil {
		o.cancel()
		return webHelperResult{}, false
	}
	o.stdin.Close()
	select {
	case <-o.exited:
	case <-hopCtx.Done():
		o.kill()
		<-o.exited
	}
	return webHelperResult{stdout: o.stdout.Bytes(), dropped: o.stdout.dropped, stderr: o.stderr.String(), err: o.err}, true
}

func (o *oneShotPredial) cancel() {
	o.stdin.Close()
	go func() {
		select {
		case <-o.exited:
		case <-time.After(5 * time.Second):
			o.kill()
		}
	}()
}

func webErrorClass(stderr string) string {
	class := ""
	for _, line := range strings.Split(stderr, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), webErrorPrefix); ok {
			if class != "" {
				return ""
			}
			class = value
		}
	}
	return class
}

func parseWebSummary(raw []byte, truncated bool, hop int, url string, maxRedirects int) (webHopOutcome, error) {
	if truncated {
		return webHopOutcome{}, errWebSummary
	}
	v, err := proofSummaryJSON(raw)
	if err != nil || v["status"] != "proof_sent" || v["hop"] != json.Number(strconv.Itoa(hop)) {
		return webHopOutcome{}, errWebSummary
	}
	if got, present := v["url"]; present && got != url {
		return webHopOutcome{}, errWebSummary
	}
	status, err := strconv.Atoi(string(jsonNumber(v["status_code"])))
	final, isBool := v["final"].(bool)

	if err != nil || status < 200 || status > 999 || !isBool {
		return webHopOutcome{}, errWebSummary
	}
	next, hasNext := v["next_url"]
	if final {
		if hasNext {
			return webHopOutcome{}, errWebSummary
		}
		return webHopOutcome{final: true}, nil
	}
	nextURL, isString := next.(string)
	if !hasNext || !isString || hop >= maxRedirects || status != 301 && status != 302 && status != 303 && status != 307 && status != 308 {
		return webHopOutcome{}, errWebSummary
	}
	if canonical, _, err := canonicalWebURL(nextURL); err != nil || canonical != nextURL {
		return webHopOutcome{}, errWebSummary
	}
	return webHopOutcome{next: nextURL}, nil
}

func jsonNumber(v any) json.Number {
	n, _ := v.(json.Number)
	return n
}
