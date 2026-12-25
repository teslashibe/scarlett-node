package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/teslashibe/scarlett-node/internal/worker"
)

func saveVerifiedRedditFixture(t *testing.T, p *servicePool, path, id, username string) {
	t.Helper()
	identity := worker.VerifiedRedditIdentity{ID: id, Username: username, Stamp: worker.RedditSessionStamp(path)}
	if err := saveRedditIdentity(p.config.StateDir, path, identity); err != nil {
		t.Fatal("persist synthetic verified Reddit identity:", err)
	}
}

func redditPoolFixture(t *testing.T) (*servicePool, accountFile) {
	t.Helper()
	p := poolFixture(t, "reddit_read")
	p.config.RedditConcurrency = 2
	p.entries["reddit_read"].capacity = 2
	f := accountFile{Version: 1, Accounts: []providerAccount{}}
	for _, id := range []string{"r01", "r02"} {
		path := filepath.Join(p.config.StateDir, id+".json")
		writePrivateFixture(path, []byte(redditCredential("saved-"+id)), 0600)
		f.Accounts = append(f.Accounts, providerAccount{ID: id, Service: "reddit_read", Path: path, Concurrency: 1})
	}
	saveAccountFixture(t, p, f)
	for _, account := range f.Accounts {
		saveVerifiedRedditFixture(t, p, account.Path, "t2_"+account.ID, "User-"+account.ID)
	}
	return p, f
}

func TestRedditRelayAdvertisementRequiresOptIn(t *testing.T) {
	p, _ := redditPoolFixture(t)
	p.config.XRelay = false
	if len(healthKind(t, p, "reddit_read").ProofModes) != 0 {
		t.Fatal("relay advertised before opt-in")
	}
	p.config.XRelay = true
	if !slices.Equal(healthKind(t, p, "reddit_read").ProofModes, []string{"mpc", "relay"}) {
		t.Fatal("missing advertised Reddit proof modes")
	}
}

func TestRedditPoolSelectsDistinctVerifiedAccounts(t *testing.T) {
	p, f := redditPoolFixture(t)
	one, ok := p.acquireAccount("reddit_read")
	if !ok {
		t.Fatal("first Reddit account unavailable")
	}
	two, ok := p.acquireAccount("reddit_read")
	if !ok || one.id == two.id {
		t.Fatal("distinct Reddit accounts not selected")
	}
	if one.config.RedditSession == two.config.RedditSession || one.config.ExpectedRedditStamp == "" || one.config.ExpectedRedditIdentity == "" || one.config.XSession == one.config.RedditSession {
		t.Fatal("Reddit credentials and identity were not pinned")
	}
	if _, ok := p.acquireAccount("reddit_read"); ok {
		t.Fatal("aggregate/per-account concurrency exceeded")
	}
	if h := healthKind(t, p, "reddit_read"); h.InFlight != 2 || h.Capacity != 2 {
		t.Fatal("Reddit service occupancy incorrect", h)
	}
	p.finishAccount(one, "")
	p.finishAccount(two, "")
	for _, account := range f.Accounts {
		if status := p.accountStatus(); len(status) != 2 || status[0].Service != "reddit_read" || status[1].Service != "reddit_read" {
			t.Fatal("Reddit account status missing", status, account)
		}
	}
}

func TestRedditPoolAdmitsOneHundredAccountsAndSerializesHealth(t *testing.T) {
	p := poolFixture(t, "reddit_read")
	p.config.RedditConcurrency = 32
	p.entries["reddit_read"].capacity = 32
	f := accountFile{Version: 1, Accounts: []providerAccount{}}
	for i := 1; i <= 100; i++ {
		id := fmt.Sprintf("r%03d", i)
		path := filepath.Join(p.config.StateDir, id+".json")
		writePrivateFixture(path, []byte(redditCredential("saved-"+id)), 0600)
		f.Accounts = append(f.Accounts, providerAccount{ID: id, Service: "reddit_read", Path: path, Concurrency: 1})
	}
	saveAccountFixture(t, p, f)
	for _, account := range f.Accounts {
		saveVerifiedRedditFixture(t, p, account.Path, "t2_"+account.ID, "User-"+account.ID)
	}
	// Acquire up to the 32-job coordinator ceiling at once, then rotate across
	// all 100 pooled identities and verify health serialization at 100 accounts.
	seen := map[string]bool{}
	for round := 0; len(seen) < 100; round++ {
		leases := []*accountLease{}
		for range 32 {
			lease, ok := p.acquireAccount("reddit_read")
			if !ok {
				break
			}
			leases = append(leases, lease)
		}
		if round == 0 {
			if len(leases) != 32 {
				t.Fatalf("expected 32 concurrent Reddit leases, got %d", len(leases))
			}
			if _, ok := p.acquireAccount("reddit_read"); ok {
				t.Fatal("33rd concurrent Reddit lease admitted past concurrency ceiling")
			}
			if h := healthKind(t, p, "reddit_read"); h.InFlight != 32 || h.Capacity != 32 {
				t.Fatalf("unexpected 32-concurrency Reddit health: %+v", h)
			}
		}
		if len(leases) == 0 {
			t.Fatalf("pool exhausted early after %d distinct accounts", len(seen))
		}
		for _, lease := range leases {
			if seen[lease.id] {
				t.Fatal("account selected twice before rotation", lease.id)
			}
			seen[lease.id] = true
			p.finishAccount(lease, "reddit_rate_limited")
		}
	}
	status := p.accountStatus()
	if len(status) != 100 || !validAccountStatuses(status) {
		t.Fatalf("100-account Reddit status invalid: len=%d", len(status))
	}
	// Reloading account-health.json with 100 resting Reddit entries must succeed.
	reloaded := poolFixture(t, "reddit_read")
	reloaded.config.StateDir = p.config.StateDir
	reloaded.config.AccountsFile = p.config.AccountsFile
	reloaded.config.RedditConcurrency = 32
	reloaded.entries["reddit_read"].capacity = 32
	reloaded.refreshAccounts(time.Now())
	if reloaded.healthError || len(reloaded.saved) != 100 {
		t.Fatalf("100-account health reload failed: healthError=%v saved=%d", reloaded.healthError, len(reloaded.saved))
	}
}

func TestRedditPoolSettlesProviderFailures(t *testing.T) {
	p, _ := redditPoolFixture(t)
	limited, ok := p.acquireAccount("reddit_read")
	if !ok {
		t.Fatal("rate-limit account unavailable")
	}
	failed, ok := p.acquireAccount("reddit_read")
	if !ok {
		t.Fatal("failed-read account unavailable")
	}
	p.finishAccount(limited, "reddit_rate_limited")
	p.finishAccount(failed, "reddit_request_failed")
	states := map[string]accountStatus{}
	for _, row := range p.accountStatus() {
		states[row.ID] = row
	}
	if got := states[limited.id]; got.State != "exhausted" || got.LastError != "reddit_rate_limited" || got.RestUntil.IsZero() {
		t.Fatal("Reddit rate limit did not rest its account", got)
	}
	if got := states[failed.id]; got.State != "unreachable" || got.LastError != "reddit_request_failed" {
		t.Fatal("Reddit read failure did not rest its account", got)
	}
}

func TestRedditPoolRequiresVerifiedCurrentSession(t *testing.T) {
	p, f := redditPoolFixture(t)
	writePrivateFixture(f.Accounts[0].Path, []byte(redditCredential("changed")), 0600)
	lease, ok := p.acquireAccount("reddit_read")
	if !ok || lease.id != "r02" {
		t.Fatal("changed unverified session remained eligible", lease, ok)
	}
	p.finishAccount(lease, "")
	writePrivateFixture(f.Accounts[1].Path, []byte(redditCredential("changed-again")), 0600)
	if _, ok := p.acquireAccount("reddit_read"); ok {
		t.Fatal("unverified Reddit sessions admitted")
	}
	status := p.accountStatus()
	for _, row := range status {
		if row.State != "identity_unverified" || row.Capacity != 0 || !validAccountStatuses(status) {
			t.Fatal("unverified Reddit account status incorrect", row)
		}
	}
}

func TestRedditLeaseReadyFencesReconnect(t *testing.T) {
	p, f := redditPoolFixture(t)
	lease, ok := p.acquireAccount("reddit_read")
	if !ok {
		t.Fatal("Reddit account unavailable")
	}
	if ready := lease.config.AccountReady(""); !ready {
		t.Fatal("admitted Reddit session not ready")
	}
	writePrivateFixture(f.Accounts[0].Path, []byte(redditCredential("replacement")), 0600)
	writePrivateFixture(f.Accounts[1].Path, []byte(redditCredential("replacement")), 0600)
	if lease.config.AccountReady("") {
		t.Fatal("reconnected Reddit session remained ready under old lease")
	}
	p.finishAccount(lease, "")
}

func TestRedditReadBoundToLogin(t *testing.T) {
	p, _ := redditPoolFixture(t)
	l, ok := p.acquireAccount("reddit_read")
	if !ok {
		t.Fatal("missing account")
	}
	observe := l.config.ObserveRedditRead
	observe("search", 403, false)
	observe("post_comments", 200, true)
	for _, row := range p.accountStatus() {
		if row.ID != l.id {
			if row.Reads != nil {
				t.Fatal("cross-account evidence")
			}
			continue
		}
		if row.Reads == nil || row.Reads.Search.HTTP != 403 || !row.Reads.PostComments.Served {
			t.Fatal("missing results")
		}
	}
	l.account.redditIdentity.Stamp = "replacement"
	observe("search", 200, true)
	l.config.AccountCooldown(30 * time.Minute)
	if !l.account.entry.restUntil.IsZero() {
		t.Fatal("late cooldown held the replacement login")
	}
	if l.account.redditReads.Search.Served {
		t.Fatal("late result overwrote replacement")
	}
}

func TestRedditVerifiedAccountsStartReadyAndRecoverFromRest(t *testing.T) {
	p, _ := redditPoolFixture(t)
	if h := healthKind(t, p, "reddit_read"); h.State != "ready" || h.Capacity != 2 {
		t.Fatalf("verified Reddit service should start ready without polling, got %+v", h)
	}
	for _, row := range p.accountStatus() {
		if row.State != "ready" {
			t.Fatalf("verified Reddit account %s should start ready, got %+v", row.ID, row)
		}
	}

	lease, ok := p.acquireAccount("reddit_read")
	if !ok {
		t.Fatal("Reddit account unavailable")
	}
	p.finishAccount(lease, "reddit_request_failed")
	states := map[string]accountStatus{}
	for _, row := range p.accountStatus() {
		states[row.ID] = row
	}
	if got := states[lease.id]; got.State != "unreachable" || got.RestUntil.IsZero() {
		t.Fatalf("expected unreachable with rest window, got %+v", got)
	}

	// Expire the rest window; the next refresh should restore ready without
	// falling back to configured or polling Reddit.
	p.mu.Lock()
	lease.account.entry.restUntil = time.Now().Add(-time.Second)
	p.mu.Unlock()
	states = map[string]accountStatus{}
	for _, row := range p.accountStatus() {
		states[row.ID] = row
	}
	if got := states[lease.id]; got.State != "ready" || !got.RestUntil.IsZero() {
		t.Fatalf("expected account to return to ready after rest expiry, got %+v", got)
	}

	// An expired session must stay auth_required across refreshes.
	lease2, ok := p.acquireAccount("reddit_read")
	if !ok {
		t.Fatal("second Reddit account unavailable")
	}
	p.finishAccount(lease2, "auth_required")
	states = map[string]accountStatus{}
	for _, row := range p.accountStatus() {
		states[row.ID] = row
	}
	if got := states[lease2.id]; got.State != "auth_required" {
		t.Fatalf("expected auth_required to persist across refreshes, got %+v", got)
	}
}
