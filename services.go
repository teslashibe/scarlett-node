package main

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/teslashibe/scarlett-node/internal/attempts"
	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

type serviceEntry struct {
	enabled                 bool
	capacity, inFlight      int
	state, lastError, stamp string
	restUntil               time.Time
	helperMissing           bool
	localAuthInvalid        bool
	xRestIdentity           string
}
type servicePool struct {
	mu                                      sync.Mutex
	config                                  config.Config
	entries                                 map[string]*serviceEntry
	accounts                                map[string]*pooledAccount
	saved                                   map[string]savedAccountHealth
	next                                    map[string]int
	accountMode, accountsError, healthError bool
	xCooldowns                              map[string]xIdentityCooldown
	xWarmup                                 map[string]xWarmupRecord
	xWarmupStamp                            string
	xInFlight                               map[string]int
	activeCoordinatorLeases                 map[*accountLease]coordinator.ActiveLease
	xIdentityError, xIdentityHealthError    bool
	redditIdentityError                     bool
	xEligibility                            func(string, string, time.Time) time.Time
	availabilityChanges                     chan<- struct{}
	xRecovery                               func() ([]attempts.Record, error)
	xRecoveryIdentities                     map[string]bool
	xRecoveryUnknown                        bool
	web                                     *pooledAccount
	browser                                 worker.BrowserTier
	browserInFlight                         int
	webLimit                                *worker.WebLimiter
}

func newServicePool(c config.Config) *servicePool {
	p := &servicePool{next: map[string]int{}, config: c, entries: map[string]*serviceEntry{"x_read": {capacity: c.XConcurrency}, "reddit_read": {capacity: c.RedditConcurrency}, "web": {capacity: c.WebConcurrency}}}
	if c.XAccountConcurrency > 0 {
		p.entries["x_read"].capacity = min(c.XConcurrency, c.XAccountConcurrency)
	}
	for _, kind := range c.Services {
		p.entries[kind].enabled = true
	}
	p.web = &pooledAccount{spec: providerAccount{"web", "web", "", c.WebConcurrency}, entry: p.entries["web"]}
	if c.WebConcurrencyAuto && c.Enabled("web") {
		p.webLimit = worker.NewWebLimiter(worker.WebLimitOptions{Min: config.WebAutoMin, Start: config.WebAutoStart, Max: c.WebConcurrency, OnChange: p.webLimitChanged})
		p.entries["web"].capacity = p.webLimit.Limit()
	}
	return p
}

func (p *servicePool) webLimitChanged(change worker.WebLimitChange) {
	fmt.Fprintf(os.Stderr, "web: pages at once %d -> %d (%s)\n", change.From, change.To, change.Reason)
	p.notifyAvailability()
}

type webLimitStatus struct {
	Mode      string     `json:"limit_mode"`
	Limit     int        `json:"limit"`
	Reason    string     `json:"limit_reason,omitempty"`
	ChangedAt *time.Time `json:"limit_changed_at,omitempty"`
}

func (p *servicePool) webLimitStatus() *webLimitStatus {
	if !p.config.Enabled("web") {
		return nil
	}
	if p.webLimit == nil {
		return &webLimitStatus{Mode: "fixed", Limit: p.config.WebConcurrency}
	}
	s := p.webLimit.Status()
	status := &webLimitStatus{Mode: "auto", Limit: s.Limit, Reason: s.Reason}
	if !s.ChangedAt.IsZero() {
		at := s.ChangedAt.UTC()
		status.ChangedAt = &at
	}
	return status
}

func validWebLimitStatus(s *webLimitStatus) bool {
	switch {
	case s == nil:
		return true
	case s.Mode == "fixed":
		return s.Limit >= 1 && s.Limit <= 32 && s.Reason == "" && s.ChangedAt == nil
	case s.Mode == "auto":
		return s.Limit >= config.WebAutoMin && s.Limit <= config.WebAutoMax && worker.ValidWebLimitReason(s.Reason) && (s.ChangedAt == nil) == (s.Reason == worker.WebLimitStart)
	}
	return false
}
func (p *servicePool) refresh(now time.Time) {
	p.refreshWeb(now)
	if p.refreshAccounts(now) {
		return
	}
	_, helperError := exec.LookPath(p.config.Prover)
	for kind, s := range p.entries {
		if kind == "web" {
			continue
		}
		if !s.enabled {
			s.state = "not_added"
			continue
		}
		refreshAccount(p.accounts[kind+":legacy"], now, helperError != nil)
	}
	p.refreshRedditIdentities()
	p.refreshXRecovery()
}

func blockOperationAvailability(services []coordinator.ServiceHealth) {
	for i := range services {
		for j := range services[i].OperationAvailability {
			services[i].OperationAvailability[j].RunnableCapacity = 0
		}
	}
}

func (p *servicePool) health() []coordinator.ServiceHealth {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.refresh(now)
	out := []coordinator.ServiceHealth{}
	kinds := []string{"x_read", "web"}
	if p.entries["reddit_read"].enabled {
		kinds = append(kinds, "reddit_read")
	}
	halted := worker.RelayHalted()
	for _, kind := range kinds {
		s := p.entries[kind]
		capacity := 0
		if s.enabled {
			capacity = s.capacity
			if s.state != "configured" && s.state != "ready" {
				capacity = s.inFlight
			}
			if kind == "web" {
				capacity = max(capacity, s.inFlight)
			}
			if (kind == "x_read" || kind == "reddit_read") && halted {
				capacity = s.inFlight
			}
		}
		if kind == "x_read" && s.enabled && !p.accountMode {
			if a := p.accounts["x_read:legacy"]; a != nil && (p.xReadyAt(a, now).After(now) || p.xRecoveryHolds(a)) {
				capacity = s.inFlight
			}
		}
		h := coordinator.ServiceHealth{Kind: kind, State: s.state, Capacity: capacity, InFlight: s.inFlight, LastErrorCode: s.lastError}
		if (kind == "x_read" || kind == "reddit_read") && s.enabled && halted {
			h.LastErrorCode = "relay_misuse"
		}
		if capacity == 0 && (h.State == "ready" || h.State == "configured") {
			h.State = "exhausted"
		}
		if kind == "x_read" && s.enabled && !p.accountMode {
			if a := p.accounts["x_read:legacy"]; a != nil && a.identity.ID != "" {
				configured := max(capacity, s.capacity)
				h.ConfiguredCapacity = &configured
				for _, op := range []string{"search", "profile", "post", "thread"} {
					hint := coordinator.OperationAvailability{Operation: op, RunnableCapacity: max(0, capacity-s.inFlight)}
					if at := p.xReadyAt(a, now, op); at.After(now) {
						hint.RunnableCapacity = 0
						if !at.After(now.Add(30 * 24 * time.Hour)) {
							utc := at.UTC()
							hint.NextReadyAt = &utc
						}
					}
					h.OperationAvailability = append(h.OperationAvailability, hint)
				}
			}
		}
		if kind == "x_read" && s.enabled && p.accountMode {
			a := p.xAvailability(now)
			h.ConfiguredCapacity, h.ActiveAccounts, h.ReadyAccounts, h.CoolingAccounts = &a.configured, &a.active, &a.ready, &a.cooling
			runnable := max(0, capacity-s.inFlight)
			h.RunnableCapacity = &runnable
			for _, operation := range []string{"search", "profile", "post", "thread"} {
				a := p.xAvailability(now, operation)
				opRunnable := min(a.available, max(0, a.configured-s.inFlight))
				if halted {
					opRunnable = 0
				}
				hint := coordinator.OperationAvailability{Operation: operation, RunnableCapacity: opRunnable}
				if a.cooling > 0 && !a.next.IsZero() && !a.next.After(now.Add(30*24*time.Hour)) {
					next := a.next.UTC()
					hint.NextReadyAt = &next
				}
				h.OperationAvailability = append(h.OperationAvailability, hint)
				if hint.RunnableCapacity > 0 && h.State == "exhausted" && h.LastErrorCode == "" {
					h.State = "configured"
				}
			}
			if !a.next.IsZero() && !a.next.After(now.Add(30*24*time.Hour)) {
				next := a.next.UTC()
				h.NextReadyAt = &next
			}
		}
		for account, lease := range p.activeCoordinatorLeases {
			if account.kind == kind {
				h.ActiveLeases = append(h.ActiveLeases, lease)
			}
		}
		sort.Slice(h.ActiveLeases, func(i, j int) bool { return h.ActiveLeases[i].JobID < h.ActiveLeases[j].JobID })
		if len(h.ActiveLeases) > min(32, h.InFlight) {
			h.ActiveLeases = nil
		}
		if s.enabled {
			h.MaxInputBytes = p.config.MaxInputBytes
			if kind == "web" {
				h.Egress = p.config.WebEgress()
				browser := p.browserHealthLocked(capacity)
				h.Browser = &browser
			}
			if kind == "x_read" || kind == "reddit_read" {
				if worker.RelayPaused() {
					h.ProofModes = nil
				} else {
					h.ProofModes = []string{"relay"}
				}
			}
		}
		out = append(out, h)
	}
	return out
}

func (p *servicePool) xAccounts() []worker.XAccount {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.refresh(now)
	out := []worker.XAccount{}
	if p.accountsError || p.healthError {
		return out
	}
	keys := []string{}
	for key, a := range p.accounts {
		if a.spec.Service == "x_read" && !a.removed && !p.xRecoveryHolds(a) && (a.entry.state == "configured" || a.entry.state == "ready") && !p.xFirstReadAt(a, now, p.xReadyAt(a, now)).After(now) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		a := p.accounts[key]
		out = append(out, worker.XAccount{ID: a.spec.ID, Path: a.spec.Path})
	}
	return out
}

func (p *servicePool) xRefreshAllowed(path string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.refresh(now)
	for _, a := range p.accounts {
		if a.spec.Service == "x_read" && a.spec.Path == path && !a.removed && !p.healthError && !p.accountsError && (a.entry.state == "configured" || a.entry.state == "ready") {
			return !p.xRecoveryHolds(a) && !p.xFirstReadAt(a, now, p.xReadyAt(a, now)).After(now)
		}
	}
	return false
}

func (p *servicePool) acquire(kind string) bool { _, ok := p.acquireAccount(kind); return ok }
func (p *servicePool) finish(kind, code string) {
	if kind == "web" {
		p.finishAccount(&accountLease{id: "web", kind: "web", config: p.config, account: p.web}, code)
		return
	}
	p.mu.Lock()
	p.initAccounts()
	a := p.accounts[kind+":legacy"]
	lease := &accountLease{kind: kind, account: a, config: p.config}
	if a != nil && kind == "x_read" {
		lease.xStamp = worker.XSessionStamp(a.spec.Path)
		lease.xIdentity = a.identity.ID
		for admitted := range a.xLeases {
			lease = admitted
			break
		}
	}
	p.mu.Unlock()
	if a != nil {
		p.finishAccount(lease, code)
	}
}

func (p *servicePool) capacity() int {
	total := 0
	for kind, ceiling := range map[string]int{"x_read": p.config.XConcurrency, "reddit_read": p.config.RedditConcurrency, "web": p.config.WebConcurrency} {
		if p.config.Enabled(kind) {
			total += ceiling
		}
	}
	return total
}

const webProxyRest = 60 * time.Second

func (p *servicePool) refreshWeb(now time.Time) {
	s := p.entries["web"]
	if !s.enabled {
		s.state, s.lastError = "not_added", ""
		return
	}
	if p.webLimit != nil {

		p.webLimit.Tick()
		s.capacity = p.webLimit.Limit()
	}
	_, helperErr := exec.LookPath(p.config.Prover)
	switch {
	case helperErr != nil:
		s.state, s.lastError = "unreachable", "prover_error"
	case worker.RelayHalted():

		s.state, s.lastError = "unreachable", "relay_misuse"
	case !worker.RelayRestUntil().IsZero():

		s.state, s.lastError = "unreachable", "execution_uncertain"
	case now.Before(s.restUntil):
		s.state, s.lastError = "unreachable", "web_proxy_failed"
	case s.state != "ready":
		s.state, s.lastError, s.restUntil = "configured", "", time.Time{}
	}
}

func (p *servicePool) acquireWebLocked(browser bool) (*accountLease, bool) {
	s := p.entries["web"]
	if !s.enabled || s.state != "configured" && s.state != "ready" || s.inFlight >= s.capacity {
		return nil, false
	}
	if browser {
		if h := p.browserHealthLocked(s.capacity); h.State != "ready" || p.browserInFlight >= h.Capacity {
			return nil, false
		}
		p.browserInFlight++
	}
	s.inFlight++
	c := p.config
	c.LocalAccountID = "web"
	if p.webLimit != nil {

		c.WebObserver = p.webLimit.Admit(s.inFlight)
	}
	return &accountLease{id: "web", kind: "web", config: c, account: p.web, browser: browser}, true
}

var browserReasons = map[string]bool{
	"disabled": true, "web_unavailable": true, "memory_low": true, "disk_low": true, "runtime_missing": true, "runtime_invalid": true,
	"browser_downloading": true, "browser_download_failed": true, "browser_invalid": true, "deps_missing": true, "sandbox_unavailable": true, "helper_failed": true,
}

func (p *servicePool) browserHealthLocked(webCapacity int) coordinator.BrowserHealth {
	s := p.entries["web"]
	unavailable := func(reason string) coordinator.BrowserHealth {
		return coordinator.BrowserHealth{State: "unavailable", Reason: reason}
	}
	switch {
	case !p.config.WebBrowser:
		return unavailable("disabled")
	case s.state != "configured" && s.state != "ready":
		return unavailable("web_unavailable")
	case p.browser == nil:
		return unavailable("runtime_missing")
	}
	status := p.browser.Status()
	if !status.Ready {
		if !browserReasons[status.Reason] || status.Reason == "disabled" || status.Reason == "web_unavailable" {
			return unavailable("helper_failed")
		}
		return unavailable(status.Reason)
	}
	capacity := min(status.Capacity, config.MaxWebBrowserConcurrency, webCapacity)
	if capacity < 1 || status.Version == "" || len(status.Version) > 64 {
		return unavailable("helper_failed")
	}
	if status.KillBytes < 1 {
		return unavailable("helper_failed")
	}
	return coordinator.BrowserHealth{State: "ready", Capacity: capacity, InFlight: min(p.browserInFlight, capacity), Version: status.Version, KillBytes: status.KillBytes, Solvers: browserSolvers(status.Solvers)}
}

func browserSolvers(in []string) []string {
	var out []string
	for _, name := range []string{"capmonster", "capsolver", "2captcha"} {
		if slices.Contains(in, name) {
			out = append(out, name)
		}
	}
	return out
}

func (p *servicePool) settleWeb(code string) {
	s := p.entries["web"]
	switch code {
	case "":
		s.state, s.lastError = "ready", ""
	case "web_proxy_failed":
		s.state, s.lastError, s.restUntil = "unreachable", code, time.Now().Add(webProxyRest)
	}
}
