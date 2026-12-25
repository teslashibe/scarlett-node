package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"time"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/localfs"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

type pooledAccount struct {
	spec               providerAccount
	entry              *serviceEntry
	removed            bool
	renewing           *renewalAttempt
	renewAfter         time.Time
	identity           worker.VerifiedXIdentity
	redditIdentity     worker.VerifiedRedditIdentity
	redditReadIdentity worker.VerifiedRedditIdentity
	redditReads        worker.ProviderReads
	duplicate          bool
	lastUsed           time.Time
	xLeases            map[*accountLease]struct{}
}
type accountLease struct {
	id, kind       string
	config         config.Config
	account        *pooledAccount
	xStamp         string
	xIdentity      string
	redditStamp    string
	redditIdentity string
	quotaUntil     time.Time
	// browser marks a web lease that holds a browser slot too.
	browser bool
}
type accountStatus struct {
	Reads     *worker.ProviderReads `json:"reads,omitempty"`
	ID        string                `json:"id"`
	Service   string                `json:"service"`
	State     string                `json:"state"`
	Capacity  int                   `json:"capacity"`
	InFlight  int                   `json:"in_flight"`
	LastError string                `json:"last_error_code,omitempty"`
	RestUntil time.Time             `json:"rest_until,omitempty"`
	Username  string                `json:"username,omitempty"`
}
type savedAccountHealth struct {
	// Older readers ignore this optional marker and conservatively quarantine.
	LocalAuthInvalid bool      `json:"local_auth_invalid,omitempty"`
	State            string    `json:"state"`
	Error            string    `json:"error,omitempty"`
	Stamp            string    `json:"stamp,omitempty"`
	RestUntil        time.Time `json:"rest_until,omitempty"`
	XIdentity        string    `json:"x_identity,omitempty"`
}

const maxAccountHealthBytes = 65536

func validAccountStatuses(status []accountStatus) bool {
	if len(status) > maxTotalProviderAccounts+maxProviderAccounts {
		return false
	}
	for _, s := range status {
		localIdentityState := sessionAccountService(s.Service) && (s.State == "identity_unverified" || s.State == "duplicate_account") && s.LastError == "" && s.Capacity == 0
		if (!validAccountID(s.ID) && s.ID != "legacy") || !validProviderService(s.Service) || s.Capacity < 0 || s.Capacity > 32 || s.InFlight < 0 || s.InFlight > 32 || !validHealth(s.State, s.LastError) && !localIdentityState || !validAccountStatusUsername(s.Service, s.Username) {
			return false
		}
	}
	return true
}
func validHealth(state, code string) bool {
	switch state {
	case "configured", "ready", "auth_required", "exhausted", "unreachable", "draining":
	default:
		return false
	}
	switch code {
	case "", "auth_required", "capacity_unavailable", "x_rate_limited", "reddit_rate_limited", "prover_error", "x_request_failed", "reddit_request_failed", "report_pending", "expired", "invalid_lease", "service_unavailable", "x_incomplete", "reddit_incomplete", "execution_uncertain", "relay_misuse":
		return true
	}
	return false
}
func (p *servicePool) initAccounts() {
	if p.accounts != nil {
		return
	}
	p.accounts = map[string]*pooledAccount{}
	for _, kind := range []string{"codex", "x_read", "reddit_read"} {
		path := p.config.CodexHome
		if kind == "x_read" {
			path = p.config.XSession
		} else if kind == "reddit_read" {
			path = p.config.RedditSession
		}
		p.accounts[kind+":legacy"] = &pooledAccount{spec: providerAccount{"legacy", kind, path, p.entries[kind].capacity}, entry: p.entries[kind]}
	}
	p.saved = map[string]savedAccountHealth{}
	if p.config.StateDir == "" {
		return
	}
	mode, err := readLocalFile(filepath.Join(p.config.StateDir, "accounts-mode"), 8)
	if err == nil {
		if string(mode) != "managed\n" {
			p.healthError = true
			return
		}
		p.accountMode = true
		p.accounts = map[string]*pooledAccount{}
	} else if !os.IsNotExist(err) {
		p.healthError = true
		return
	}
	raw, e := readLocalFile(filepath.Join(p.config.StateDir, "account-health.json"), maxAccountHealthBytes)
	if os.IsNotExist(e) {
		return
	}
	if e != nil || json.Unmarshal(raw, &p.saved) != nil || p.saved == nil || len(p.saved) > maxTotalProviderAccounts {
		p.healthError = true
		return
	}
	for key, h := range p.saved {
		if !validSavedKey(key) || !validHealth(h.State, h.Error) || len(h.Stamp) > 96 || h.RestUntil.After(time.Now().Add(30*24*time.Hour)) || h.XIdentity != "" && !validCooldownIdentity(h.XIdentity) {
			p.healthError = true
			return
		}
		// The marker only qualifies a local auth_required state. Drop it from any
		// other state rather than reject the file: without it the account is
		// quarantined conservatively, as an older reader would do.
		if h.LocalAuthInvalid && (h.State != "auth_required" || h.Error != "auth_required") {
			h.LocalAuthInvalid = false
			p.saved[key] = h
		}
	}
	for key, a := range p.accounts {
		if h, ok := p.saved[key]; ok {
			a.entry.state, a.entry.lastError, a.entry.stamp, a.entry.restUntil = h.State, h.Error, h.Stamp, h.RestUntil
			a.entry.localAuthInvalid = h.LocalAuthInvalid
			a.entry.xRestIdentity = h.XIdentity
		}
	}
}
func validSavedKey(key string) bool {
	for _, kind := range []string{"codex", "x_read", "reddit_read"} {
		prefix := kind + ":"
		if len(key) > len(prefix) && key[:len(prefix)] == prefix {
			return validAccountID(key[len(prefix):]) || key[len(prefix):] == "legacy"
		}
	}
	return false
}
func (p *servicePool) saveHealth() {
	if p.config.StateDir == "" {
		return
	}
	for key, a := range p.accounts {
		e := a.entry
		if e.state == "exhausted" || e.state == "auth_required" || e.state == "unreachable" {
			local := e.localAuthInvalid && e.state == "auth_required" && e.lastError == "auth_required"
			p.saved[key] = savedAccountHealth{State: e.state, Error: e.lastError, Stamp: e.stamp, RestUntil: e.restUntil, LocalAuthInvalid: local, XIdentity: e.xRestIdentity}
		} else {
			delete(p.saved, key)
		}
	}
	if len(p.saved) > maxTotalProviderAccounts {
		p.healthError = true
		return
	}
	raw, e := json.Marshal(p.saved)
	if e != nil || writeLocalFile(p.config.StateDir, "account-health.json", raw) != nil {
		p.healthError = true
	}
}

// refreshAccounts returns false only while using the legacy single-account
// configuration. Once a private account file is observed, missing or invalid
// replacements fail closed rather than silently re-enabling legacy accounts.
func (p *servicePool) refreshAccounts(now time.Time) bool {
	p.initAccounts()
	if p.healthError {
		p.blockAccounts()
		return true
	}
	f, e := loadAccounts(p.config.AccountsFile)
	if os.IsNotExist(e) && !p.accountMode && !p.config.AccountsRequired {
		return false
	}
	if !p.accountMode {
		if p.config.StateDir != "" && writeLocalFile(p.config.StateDir, "accounts-mode", []byte("managed\n")) != nil {
			p.healthError = true
			p.blockAccounts()
			return true
		}
		p.accountMode = true
		for kind, old := range p.entries {
			if kind != "web" {
				p.entries[kind] = &serviceEntry{enabled: old.enabled, capacity: old.capacity}
			}
		}
	}
	if e != nil || p.healthError {
		p.blockAccounts()
		return true
	}
	p.accountsError = false
	for _, a := range p.accounts {
		a.removed = true
	}
	for _, spec := range f.Accounts {
		key := spec.Service + ":" + spec.ID
		a := p.accounts[key]
		if a == nil {
			if len(p.accounts) >= maxTotalProviderAccounts {
				p.blockAccounts()
				return true
			}
			a = &pooledAccount{spec: spec, entry: &serviceEntry{capacity: spec.Concurrency}}
			if h, ok := p.saved[key]; ok {
				a.entry.state, a.entry.lastError, a.entry.stamp, a.entry.restUntil = h.State, h.Error, h.Stamp, h.RestUntil
				a.entry.localAuthInvalid = h.LocalAuthInvalid
				a.entry.xRestIdentity = h.XIdentity
			}
			p.accounts[key] = a
		} else if a.spec.Path != spec.Path {
			// A changed credential location drains the selected snapshot. Admission
			// waits for its outstanding work, retaining cooldown under this local ID.
			if a.entry.inFlight > 0 || a.renewing != nil {
				if a.renewing != nil {
					a.renewing.cancel()
				}
				continue
			}
			a.spec.Path = spec.Path
			a.entry.stamp = ""
		}
		a.spec.Concurrency = spec.Concurrency
		a.entry.capacity = spec.Concurrency
		a.removed = false
	}
	_, helperErr := exec.LookPath(p.config.Prover)
	for key, a := range p.accounts {
		if a.removed {
			if a.renewing != nil {
				a.renewing.cancel()
			}
			if a.entry.inFlight == 0 && a.renewing == nil {
				delete(p.accounts, key)
			}
			continue
		}
		if a.renewing == nil {
			refreshAccount(a, now, helperErr != nil)
		}
	}
	p.refreshXIdentities(now)
	p.refreshRedditIdentities()
	p.refreshXRecovery()
	for kind, s := range p.entries {
		if kind == "web" {
			continue
		}
		s.inFlight = 0
		available := 0
		s.state = "auth_required"
		s.lastError = "auth_required"
		ready, configured, exhausted, unreachable := false, false, false, false
		for _, a := range p.accounts {
			if a.spec.Service != kind {
				continue
			}
			s.inFlight += a.entry.inFlight
			held := p.renewalHolds(a) || kind == "x_read" && p.xRecoveryHolds(a)
			identityUnavailable := kind == "x_read" && (p.xIdentityError || a.identity.ID == "" || a.duplicate) || kind == "reddit_read" && (p.redditIdentityError || a.redditIdentity.ID == "" || a.duplicate)
			if !a.removed && !held && (a.entry.state == "ready" || a.entry.state == "configured") {
				if kind == "x_read" {
					if !p.xReadyAt(a, now).After(now) {
						available += p.xGroupAvailable(a)
					}
				} else if !identityUnavailable {
					available += max(0, a.entry.capacity-a.entry.inFlight)
				}
			}
			if a.removed || held || identityUnavailable {
				if held {
					unreachable = true
				}
				continue
			}
			switch a.entry.state {
			case "ready":
				ready = true
			case "configured":
				configured = true
			case "exhausted":
				exhausted = true
			case "unreachable":
				unreachable = true
			}
		}
		ceiling := p.config.CodexConcurrency
		if kind == "x_read" {
			ceiling = p.config.XConcurrency
		} else if kind == "reddit_read" {
			ceiling = p.config.RedditConcurrency
		}
		s.capacity = min(ceiling, s.inFlight+available)
		switch {
		case !s.enabled:
			s.state, s.lastError = "not_added", ""
		case ready:
			s.state, s.lastError = "ready", ""
		case configured:
			s.state, s.lastError = "configured", ""
		case exhausted:
			s.state, s.lastError = "exhausted", "capacity_unavailable"
		case unreachable:
			s.state, s.lastError = "unreachable", "prover_error"
		}
		if kind == "x_read" && s.enabled && available == 0 && s.inFlight == 0 && p.xAvailability(now).cooling > 0 {
			s.state, s.lastError = "exhausted", ""
		}
		if kind == "x_read" && s.enabled && p.xRecoveryUnknown {
			s.capacity, s.state, s.lastError = s.inFlight, "exhausted", "capacity_unavailable"
		}
	}
	return true
}
func refreshAccount(a *pooledAccount, now time.Time, helperMissing bool) {
	s := a.entry
	path, open := a.spec.Path, localfs.OpenPrivate
	if a.spec.Service == "codex" {
		// codex-cli and open-agent-api write auth.json with an inherited Windows
		// DACL; X sessions are written by the node itself.
		path, open = filepath.Join(path, "auth.json"), localfs.OpenPrivateInherited
	}
	f, e := open(path)
	var info os.FileInfo
	if e == nil {
		info, e = f.Stat()
		f.Close()
	}
	stamp := "unavailable"
	configured := false
	if e == nil && info.Size() > 0 && info.Size() <= 65536 {
		stamp = fmt.Sprintf("%d:%d:%d", info.ModTime().UnixNano(), info.Size(), info.Mode().Perm())
		configured = true
	}
	configured = configured && (a.spec.Service != "x_read" || worker.XConfigured(path)) && (a.spec.Service != "reddit_read" || worker.RedditConfigured(path))
	if a.spec.Service == "codex" {
		configured = configured && codexAdmissionValid(a.spec.Path, codexAdmissionWindow(now))
	}
	wasLocalInvalid := s.localAuthInvalid
	stampChanged := stamp != s.stamp
	if s.state == "" || stampChanged {
		s.stamp = stamp
		s.localAuthInvalid = false
		// Credential changes can repair authentication, but do not erase a known
		// quota cooldown (including one restored after a process restart).
		if s.restUntil.IsZero() || !now.Before(s.restUntil) {
			s.lastError = ""
			s.state = "configured"
		} else if s.state == "auth_required" && wasLocalInvalid {
			s.state, s.lastError = "exhausted", "capacity_unavailable"
		}
	}
	if !configured {
		// Preserve real provider denial even as its unchanged credential ages.
		if stampChanged || s.state != "auth_required" || s.localAuthInvalid {
			s.localAuthInvalid = a.spec.Service == "codex"
		}
		s.state, s.lastError = "auth_required", "auth_required"
		return
	}
	if s.state == "auth_required" && s.localAuthInvalid {
		// Only local evaluation sets this marker, and it no longer holds.
		s.localAuthInvalid = false
		if s.restUntil.IsZero() || !now.Before(s.restUntil) {
			s.state, s.lastError = "configured", ""
		} else {
			s.state, s.lastError = "exhausted", "capacity_unavailable"
		}
	}
	if !s.restUntil.IsZero() && !now.Before(s.restUntil) {
		s.restUntil = time.Time{}
		// A quota timer cannot repair an independent authentication failure.
		if s.state != "auth_required" {
			s.state, s.lastError = "configured", ""
		}
	}
	if helperMissing {
		s.helperMissing = true
		if s.state != "auth_required" && s.state != "exhausted" {
			s.state, s.lastError = "unreachable", "prover_error"
		}
	} else if s.helperMissing {
		s.helperMissing = false
		if s.state == "unreachable" && s.lastError == "prover_error" && s.restUntil.IsZero() {
			s.state, s.lastError = "configured", ""
		}
	}
}
func (p *servicePool) acquireAccount(kind string, operation ...string) (*accountLease, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.refresh(now)
	if kind == "web" {
		// A browser-mode web lease asks for operation "browser".
		return p.acquireWebLocked(len(operation) == 1 && operation[0] == "browser")
	}
	s := p.entries[kind]
	if s == nil || !s.enabled || p.healthError || p.accountsError {
		return nil, false
	}
	capacity := s.capacity
	if kind == "x_read" && len(operation) == 1 && worker.XGraphQLOperation(operation[0]) != "" && p.accountMode {
		capacity = min(p.config.XConcurrency, s.inFlight+p.xAvailability(now, operation...).available)
	}
	if s.inFlight >= capacity {
		return nil, false
	}
	if !p.accountMode {
		if s.state != "configured" && s.state != "ready" {
			return nil, false
		}
		a := p.accounts[kind+":legacy"]
		stamp, identity := "", ""
		redditStamp, redditIdentity := "", ""
		if kind == "x_read" {
			stamp = worker.XSessionStamp(a.spec.Path)
			if stamp == "" {
				return nil, false
			}
			if p.xRecoveryHolds(a) {
				return nil, false
			}
			if p.xReadyAt(a, now, operation...).After(now) {
				return nil, false
			}
			if a.identity.Stamp == stamp {
				identity = a.identity.ID
			}
		} else if kind == "reddit_read" {
			redditStamp = worker.RedditSessionStamp(a.spec.Path)
			if redditStamp == "" || a.redditIdentity.Stamp != redditStamp || a.redditIdentity.ID == "" || a.duplicate || p.redditIdentityError {
				return nil, false
			}
			redditIdentity = a.redditIdentity.ID
		}
		s.inFlight++
		c := p.config
		c.LocalAccountID = "legacy"
		if kind == "x_read" {
			c.ExpectedXStamp = stamp
			c.ExpectedXIdentity = identity
			c.XMinGap = p.xWarmupStageGap(identity, now)
			if identity != "" {
				id := identity
				c.ObserveXOutcome = func(operation, verdict string, pages int) {
					p.observeXOutcome(id, operation, verdict, pages)
				}
			}
		} else if kind == "reddit_read" {
			c.ExpectedRedditStamp = redditStamp
			c.ExpectedRedditIdentity = redditIdentity
		}
		lease := &accountLease{id: "legacy", kind: kind, config: c, account: a, xStamp: stamp, xIdentity: identity, redditStamp: redditStamp, redditIdentity: redditIdentity}
		p.trackXLease(lease)
		lease.config.AccountCooldown = p.cooldown(lease)
		lease.config.AccountQuotaReset = p.quotaReset(lease)
		lease.config.AccountReady = p.accountReady(lease)
		if kind == "reddit_read" {
			lease.config.ObserveRedditRead = p.redditObserver(a, a.redditIdentity)
		}
		return lease, true
	}
	keys := []string{}
	for key, a := range p.accounts {
		if a.spec.Service == kind && !a.removed {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return nil, false
	}
	chosenIdx := -1
	chosenStamp := ""
	chosenRedditStamp := ""
	for offset := 0; offset < len(keys); offset++ {
		idx := (p.next[kind] + offset) % len(keys)
		a := p.accounts[keys[idx]]
		e := a.entry
		if p.renewalHolds(a) || e.inFlight >= e.capacity || e.state != "configured" && e.state != "ready" {
			continue
		}
		stamp := ""
		redditStamp := ""
		if kind == "x_read" {
			if p.xReadyAt(a, now, operation...).After(now) {
				continue
			}
			stamp = worker.XSessionStamp(a.spec.Path)
			if stamp == "" || stamp != a.identity.Stamp || p.xGroupAvailable(a) == 0 {
				continue
			}
			if chosenIdx == -1 || a.lastUsed.Before(p.accounts[keys[chosenIdx]].lastUsed) {
				chosenIdx = idx
				chosenStamp = stamp
			}
			continue
		} else if kind == "reddit_read" {
			redditStamp = worker.RedditSessionStamp(a.spec.Path)
			if redditStamp == "" || redditStamp != a.redditIdentity.Stamp || a.redditIdentity.ID == "" || a.duplicate || p.redditIdentityError {
				continue
			}
		}
		chosenIdx = idx
		chosenStamp = stamp
		chosenRedditStamp = redditStamp
		break
	}
	if chosenIdx == -1 {
		return nil, false
	}
	a := p.accounts[keys[chosenIdx]]
	e := a.entry
	e.inFlight++
	s.inFlight++
	a.lastUsed = now
	p.next[kind] = (chosenIdx + 1) % len(keys)
	c := p.config
	c.LocalAccountID = a.spec.ID
	if kind == "codex" {
		c.CodexHome = a.spec.Path
	} else if kind == "x_read" {
		c.XSession = a.spec.Path
		c.ExpectedXStamp, c.ExpectedXIdentity = chosenStamp, a.identity.ID
		c.XMinGap = p.xWarmupStageGap(a.identity.ID, now)
		if a.identity.ID != "" {
			id := a.identity.ID
			c.ObserveXOutcome = func(operation, verdict string, pages int) {
				p.observeXOutcome(id, operation, verdict, pages)
			}
		}
	} else if kind == "reddit_read" {
		c.RedditSession = a.spec.Path
		c.ExpectedRedditStamp, c.ExpectedRedditIdentity = chosenRedditStamp, a.redditIdentity.ID
	}
	lease := &accountLease{id: a.spec.ID, kind: kind, config: c, account: a, xStamp: chosenStamp, xIdentity: a.identity.ID, redditStamp: chosenRedditStamp, redditIdentity: a.redditIdentity.ID}
	p.trackXLease(lease)
	lease.config.AccountCooldown = p.cooldown(lease)
	lease.config.AccountQuotaReset = p.quotaReset(lease)
	lease.config.AccountReady = p.accountReady(lease)
	if kind == "reddit_read" {
		lease.config.ObserveRedditRead = p.redditObserver(a, a.redditIdentity)
	}
	return lease, true
}

// bindCoordinatorLease attaches public coordinator identifiers to the selected
// account's occupied slot. It runs before worker execution; references remain
// until its report returns and finishAccount releases the account.
func (p *servicePool) bindCoordinatorLease(account *accountLease, l coordinator.Lease) {
	if account == nil || l.ServiceType != account.kind {
		return
	}
	ref := coordinator.ActiveLease{JobID: l.JobID, Attempt: l.Attempt, Fence: l.Fence}
	if !ref.Valid() {
		return
	} // Opaque legacy or synthetic identifiers stay additive.
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.activeCoordinatorLeases == nil {
		p.activeCoordinatorLeases = map[*accountLease]coordinator.ActiveLease{}
	}
	if account.account.entry.inFlight < 1 {
		return
	}
	for other, prior := range p.activeCoordinatorLeases {
		if other != account && prior.JobID == ref.JobID {
			return
		}
	}
	p.activeCoordinatorLeases[account] = ref
}
func (p *servicePool) finishAccount(l *accountLease, code string) {
	if l == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s := l.account.entry
	delete(p.activeCoordinatorLeases, l)
	delete(l.account.xLeases, l)
	if s.inFlight > 0 {
		s.inFlight--
	}
	if l.kind == "web" {
		if l.browser && p.browserInFlight > 0 {
			p.browserInFlight--
		}
		p.settleWeb(code)
		return
	}
	if l.xIdentity != "" && p.xInFlight[l.xIdentity] > 0 {
		p.xInFlight[l.xIdentity]--
		if p.xInFlight[l.xIdentity] == 0 {
			delete(p.xInFlight, l.xIdentity)
		}
	}
	if l.kind == "x_read" && l.xIdentity == "" && (code == "x_rate_limited" || code == "capacity_unavailable") {
		p.refresh(time.Now())
		if l.xStamp == "" || l.account.spec.Path != l.config.XSession || worker.XSessionStamp(l.account.spec.Path) != l.xStamp {
			return // An unverified user cannot transfer quota to replacement credentials.
		}
	}
	if l.kind == "x_read" && l.xIdentity != "" && (code == "x_rate_limited" || code == "capacity_unavailable") {
		if l.quotaUntil.IsZero() {
			p.recordXCooldown(l.xIdentity, time.Now().Add(15*time.Minute), false)
		}
		p.refresh(time.Now())
		if l.account.identity.ID != l.xIdentity {
			return
		}
	}
	if l.kind == "x_read" && code == "auth_required" {
		// Login can replace credentials while an admitted job finishes. Drain
		// its slot, then refresh before deciding whether its refusal still
		// describes this account's current path and exact valid contents.
		p.refresh(time.Now())
		if l.xStamp == "" || l.account.spec.Path != l.config.XSession || worker.XSessionStamp(l.account.spec.Path) != l.xStamp {
			return
		}
	}
	if l.kind == "reddit_read" && (code == "auth_required" || code == "reddit_rate_limited") {
		p.refresh(time.Now())
		if l.redditStamp == "" || l.account.spec.Path != l.config.RedditSession || worker.RedditSessionStamp(l.account.spec.Path) != l.redditStamp {
			return
		}
	}
	// Authenticated quota follows the admitted user across replacement.
	// Without verified identity, quota applies only to the admitted credentials.
	p.settle(l.account, code, false, l.quotaUntil)
}

// xValidated applies the outcome of an X client build that asked X to
// validate the session at path: "" when the client was installed, otherwise
// the failure code. A failure moves the account exactly as a failed job
// would, so a session the node already knows is refused or unreachable is not
// advertised until a funded job finds out again.
func (p *servicePool) xValidated(path, stamp, code string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.notifyAvailability()
	p.refresh(time.Now())
	// A login may replace this path while the observer waits for p.mu. Apply
	// the old result only to the exact content that produced it.
	if stamp == "" || worker.XSessionStamp(path) != stamp {
		return
	}
	if p.healthError || p.accountsError || !p.entries["x_read"].enabled {
		return
	}
	for _, a := range p.accounts {
		if a.spec.Service == "x_read" && !a.removed && a.spec.Path == path {
			p.settle(a, code, true)
			return
		}
	}
}

// xSessionPaths is every X session path the pool still holds, including
// accounts that are removed but still draining, so a client is only evicted
// once no job can be using it.
func (p *servicePool) xSessionPaths() map[string]bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refresh(time.Now())
	keep := map[string]bool{}
	for _, a := range p.accounts {
		if a.spec.Service == "x_read" {
			keep[a.spec.Path] = true
		}
	}
	return keep
}

// settle moves an account's state for one outcome: a finished job's result
// code or, with validation set, an X client build's. Caller holds p.mu.
func (p *servicePool) settle(a *pooledAccount, code string, validation bool, knownReset ...time.Time) {
	s := a.entry
	if validation && code == "" {
		// A validated session is ready for work. It repairs nothing a job
		// reported: an authentication failure waits for a changed session file
		// and a rest runs its time. The keeper repeats this on every check, so
		// only a change is written.
		if s.state == "configured" && s.restUntil.IsZero() {
			s.state = "ready"
			p.saveHealth()
		}
		return
	}
	if code == codexLocalAuthExpired {
		// Local evidence only, so renewal may repair it. It never overrides a
		// provider denial already recorded for this credential.
		if s.state != "auth_required" {
			s.state, s.lastError, s.localAuthInvalid = "auth_required", "auth_required", a.spec.Service == "codex"
		}
		p.saveHealth()
		return
	}
	// An older concurrent result cannot repair an authoritative auth failure.
	if s.state == "auth_required" && code != "auth_required" {
		p.saveHealth()
		return
	}
	// An older transient result cannot shorten an authoritative quota reset or
	// replace its exhausted state, including when another attempt finishes later.
	if (code == "prover_error" || code == "x_request_failed" || code == "reddit_request_failed") && s.state == "exhausted" && time.Now().Before(s.restUntil) {
		p.saveHealth()
		return
	}
	s.lastError = code
	switch code {
	case "":
		if s.state != "auth_required" && s.restUntil.IsZero() {
			s.state = "ready"
		}
	case "relay_misuse":
		// The verifier misbehaved, not this account. Keep the account ready
		// for MPC-TLS work; the node-wide halt (worker.HaltRelay) is what
		// stops relay, and the code stays in lastError so status shows why.
		if s.state != "auth_required" && s.restUntil.IsZero() {
			s.state = "ready"
		}
	case "auth_required":
		s.state = "auth_required"
		s.localAuthInvalid = false
	case "x_rate_limited", "reddit_rate_limited", "capacity_unavailable":
		s.state = "exhausted"
		until := time.Now().Add(15 * time.Minute)
		if len(knownReset) == 1 && !knownReset[0].IsZero() {
			until = knownReset[0]
		}
		if until.After(s.restUntil) {
			s.restUntil = until
		}
		if a.spec.Service == "x_read" {
			p.recordXCooldown(a.identity.ID, s.restUntil, false)
		}
	case "prover_error", "x_request_failed", "reddit_request_failed":
		s.state = "unreachable"
		if until := time.Now().Add(capacityRest); until.After(s.restUntil) {
			s.restUntil = until
		}
	}
	p.saveHealth()
}

// Bind each result to the exact login selected before acceptance. A late
// completion from a removed or replaced session cannot update the new one.
func (p *servicePool) redditObserver(a *pooledAccount, login worker.VerifiedRedditIdentity) func(string, int, bool) {
	return func(operation string, status int, served bool) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if a.removed || login.Stamp == "" || login != a.redditIdentity {
			return
		}
		if a.redditReadIdentity != login {
			a.redditReads = worker.ProviderReads{}
			a.redditReadIdentity = login
		}
		r := &worker.ProviderRead{HTTP: status, Served: served, At: time.Now().Unix()}
		switch operation {
		case "search":
			a.redditReads.Search = r
		case "subreddit_search":
			a.redditReads.SubredditSearch = r
		case "subreddit_listing":
			a.redditReads.SubredditListing = r
		case "post_info":
			a.redditReads.PostInfo = r
		case "post_comments":
			a.redditReads.PostComments = r
		}
	}
}

func (p *servicePool) accountStatus() []accountStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.refresh(now)
	out := []accountStatus{}
	keys := []string{}
	for key := range p.accounts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		a := p.accounts[key]
		if !p.entries[a.spec.Service].enabled {
			continue
		}
		state := a.entry.state
		capacity := a.entry.capacity
		lastError := a.entry.lastError
		if a.spec.Service == "x_read" && p.accountMode {
			capacity = p.xGroupLimit(a)
			if a.identity.ID == "" {
				capacity = 0
			}
			switch {
			case p.xIdentityError:
				state, capacity, lastError = "unreachable", 0, "prover_error"
			case a.identity.ID == "" && (state == "configured" || state == "ready"):
				state, capacity, lastError = "identity_unverified", 0, ""
			case a.duplicate:
				state, capacity, lastError = "duplicate_account", 0, ""
			}
		} else if a.spec.Service == "reddit_read" && p.accountMode {
			if a.redditIdentity.ID == "" {
				capacity = 0
			}
			switch {
			case p.redditIdentityError:
				state, capacity, lastError = "unreachable", 0, "prover_error"
			case a.redditIdentity.ID == "" && (state == "configured" || state == "ready"):
				state, capacity, lastError = "identity_unverified", 0, ""
			case a.duplicate:
				state, capacity, lastError = "duplicate_account", 0, ""
			}
		}
		if p.accountsError {
			state, capacity, lastError = "unreachable", 0, "prover_error"
		}
		if p.renewalHolds(a) {
			state, capacity, lastError = "unreachable", 0, ""
		}
		if a.removed {
			state = "draining"
			capacity = 0
		}
		// Report temporary identity holds without persisting them as
		// credential failures or modifying any in-flight lease.
		restUntil := a.entry.restUntil
		if a.spec.Service == "x_read" && (state == "ready" || state == "configured") {
			if next := p.xFirstReadAt(a, now, p.xReadyAt(a, now)); next.After(now) {
				state, capacity, restUntil = "exhausted", a.entry.inFlight, next.UTC()
			}
		}
		username := a.identity.Username
		if a.spec.Service == "reddit_read" {
			username = a.redditIdentity.Username
		}
		out = append(out, accountStatus{ID: a.spec.ID, Service: a.spec.Service, State: state, Capacity: capacity, InFlight: a.entry.inFlight, LastError: lastError, RestUntil: restUntil, Username: username})
		if a.spec.Service == "x_read" && !a.removed {
			reads := worker.DefaultXClients().ObservedReads(a.spec.Path, a.identity)
			// A search-only hold can coexist with available profiles and posts.
			if next := p.xReadyAt(a, now, "search"); a.identity.ID != "" && next.After(now) && next.After(restUntil) {
				reads.SearchRestUntil = next.UTC().Unix()
			}
			if stage, day, dayReads, dayLimit := p.xWarmupTelemetry(a.identity.ID, now); stage != "" {
				reads.WarmupStage = stage
				reads.WarmupDay = day
				reads.DayReads = dayReads
				reads.DayLimit = dayLimit
			}
			if reads != (worker.ProviderReads{}) {
				out[len(out)-1].Reads = &reads
			}
		} else if a.spec.Service == "reddit_read" && !a.removed && a.redditIdentity == a.redditReadIdentity && a.redditReads != (worker.ProviderReads{}) {
			reads := a.redditReads
			out[len(out)-1].Reads = &reads
		}
	}
	return out
}

func (p *servicePool) cooldown(lease *accountLease) func(time.Duration) {
	return func(wait time.Duration) {
		p.mu.Lock()
		defer p.mu.Unlock()
		a, identity := lease.account, lease.xIdentity
		if lease.kind == "x_read" && identity == "" && (lease.xStamp == "" || a.spec.Path != lease.config.XSession || worker.XSessionStamp(a.spec.Path) != lease.xStamp) {
			return
		}
		if lease.kind == "reddit_read" && (a.removed || lease.redditStamp == "" || lease.redditStamp != a.redditIdentity.Stamp ||
			lease.redditIdentity != a.redditIdentity.ID || a.spec.Path != lease.config.RedditSession || worker.RedditSessionStamp(a.spec.Path) != lease.redditStamp) {
			return
		}
		if wait < 15*time.Minute {
			wait = 15 * time.Minute
		}
		// Outside the bounded scheduling window, require operator attention rather
		// than resuming earlier than an authoritative provider reset.
		if wait > 30*24*time.Hour {
			if a.spec.Service == "x_read" && identity != "" {
				p.recordXCooldown(identity, time.Time{}, true)
				p.saveHealth()
				return
			}
			a.entry.state, a.entry.lastError = "auth_required", "auth_required"
			a.entry.localAuthInvalid = false
			p.saveHealth()
			return
		}
		until := time.Now().Add(wait)
		if a.spec.Service == "x_read" && identity != "" {
			p.recordXCooldown(identity, until, false)
			p.saveHealth()
			return
		}
		if until.After(a.entry.restUntil) {
			a.entry.restUntil = until
		}
		if a.entry.state != "auth_required" {
			a.entry.state = "exhausted"
			if a.spec.Service == "reddit_read" {
				a.entry.lastError = "reddit_rate_limited"
			} else {
				a.entry.lastError = "x_rate_limited"
			}
		}
		p.saveHealth()
	}
}

func (p *servicePool) blockAccounts() {
	p.accountsError = true
	for kind, s := range p.entries {
		if kind == "web" {
			continue // No account file governs web.
		}
		inFlight := 0
		for _, a := range p.accounts {
			if a.spec.Service == kind {
				inFlight += a.entry.inFlight
			}
		}
		s.inFlight, s.capacity = inFlight, inFlight
		// A legacy account shares this entry; the forced state is not local expiry.
		s.localAuthInvalid = false
		if s.enabled {
			s.state, s.lastError = "unreachable", "prover_error"
		} else {
			s.state, s.lastError = "not_added", ""
		}
	}
}
