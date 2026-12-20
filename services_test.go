package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

func poolFixture(t *testing.T, selected ...string) *servicePool {
	t.Helper()
	dir := privateTestDir(t)
	home := filepath.Join(dir, "codex")
	privateFixtureMkdir(home, 0700)
	writePrivateFixture(filepath.Join(home, "auth.json"), freshSyntheticCodexAuth(), 0600)
	session := filepath.Join(dir, "session.json")
	writePrivateFixture(session, []byte(`{"auth_token":"synthetic-auth","ct0":"synthetic-csrf"}`), 0600)
	helper := fixtureHelperPath(dir)
	if e := installFixtureHelper(helper); e != nil {
		t.Fatal(e)
	}
	return newServicePool(config.Config{StateDir: dir, AccountsFile: filepath.Join(dir, "accounts.json"), Services: selected, CodexHome: home, XSession: session, Prover: helper, CodexConcurrency: 2, XConcurrency: 1, RedditConcurrency: 1, WebConcurrency: 4, MaxInputBytes: 32768, MaxOutputTokens: 2048})
}

func TestMissingProofHelperNeverAdvertisesConfiguredCapacity(t *testing.T) {
	p := poolFixture(t, "codex", "x_read")
	if e := os.Remove(p.config.Prover); e != nil {
		t.Fatal(e)
	}
	if p.acquire("codex") || p.acquire("x_read") {
		t.Fatal("missing helper accepted work")
	}
	for _, s := range p.health() {
		if s.Kind == "web" {
			if s.State != "not_added" {
				t.Fatal("unselected web service reported", s.State)
			}
			continue
		}
		if s.State != "unreachable" || s.LastErrorCode != "prover_error" {
			t.Fatal("helper unavailable not reported")
		}
	}
	if e := makeHelperUnusable(p.config.Prover); e != nil {
		t.Fatal(e)
	}
	if p.acquire("codex") {
		t.Fatal("nonexecutable helper accepted")
	}
	if e := restoreFixtureHelper(p.config.Prover); e != nil {
		t.Fatal(e)
	}
	if !p.acquire("codex") || !p.acquire("x_read") {
		t.Fatal("installed helper did not restore configuration")
	}
	p.finish("codex", "")
	p.finish("x_read", "")
}

// After the node catches its verifier misusing a session, the heartbeat stops
// offering relay but keeps offering MPC, and the account that carried the
// relay session stays ready rather than being penalised for the verifier.
func TestRelayHaltDropsRelayFromHeartbeatAndKeepsAccountReady(t *testing.T) {
	worker.ResetRelayHaltForTests()
	t.Cleanup(worker.ResetRelayHaltForTests)
	p := poolFixture(t, "x_read")
	p.config.XRelay = true
	if got := healthKind(t, p, "x_read").ProofModes; !reflect.DeepEqual(got, []string{"mpc", "relay"}) {
		t.Fatalf("opted-in heartbeat advertises %v", got)
	}
	if !p.acquire("x_read") {
		t.Fatal("ready account refused work")
	}
	worker.HaltRelay("test")
	p.finish("x_read", "relay_misuse")
	h := healthKind(t, p, "x_read")
	if !reflect.DeepEqual(h.ProofModes, []string{"mpc"}) {
		t.Fatalf("halted heartbeat advertises %v", h.ProofModes)
	}
	if h.State != "ready" || h.LastErrorCode != "relay_misuse" {
		t.Fatalf("account after misuse: state %q code %q, want ready with the code recorded", h.State, h.LastErrorCode)
	}
	if !p.acquire("x_read") {
		t.Fatal("account unavailable for MPC work after a relay halt")
	}
	p.finish("x_read", "")
	// The halt survives an ordinary success; only a restart clears it.
	if got := healthKind(t, p, "x_read").ProofModes; !reflect.DeepEqual(got, []string{"mpc"}) {
		t.Fatalf("halt cleared by a later success: %v", got)
	}
}
func healthKind(t *testing.T, p *servicePool, kind string) coordinator.ServiceHealth {
	t.Helper()
	for _, s := range p.health() {
		if s.Kind == kind {
			return s
		}
	}
	t.Fatal("missing service")
	return coordinator.ServiceHealth{}
}

// A relay rest after unopened sessions drops relay from the heartbeat the
// same way, keeps the account ready for MPC, and ends on its own.
func TestRelayRestDropsRelayFromHeartbeatUntilItEnds(t *testing.T) {
	worker.ResetRelayHaltForTests()
	t.Cleanup(worker.ResetRelayHaltForTests)
	p := poolFixture(t, "x_read")
	p.config.XRelay = true
	before := healthKind(t, p, "x_read").State
	if !p.acquire("x_read") {
		t.Fatal("ready account refused work")
	}
	// The unopened session does not count against the account.
	p.finish("x_read", "execution_uncertain")
	worker.RestRelayForTests()
	h := healthKind(t, p, "x_read")
	if !reflect.DeepEqual(h.ProofModes, []string{"mpc"}) || h.State != before {
		t.Fatalf("resting heartbeat: modes %v state %q, was %q", h.ProofModes, h.State, before)
	}
	if !p.acquire("x_read") {
		t.Fatal("account unavailable for MPC work during a relay rest")
	}
	p.finish("x_read", "")
	if servableDeclineReason(p.config, coordinator.Lease{ServiceType: "x_read"}) != coordinator.RejectOther {
		t.Fatal("a relay offer during the rest is not declined as the node's own state")
	}
	worker.ResetRelayHaltForTests()
	if got := healthKind(t, p, "x_read").ProofModes; !reflect.DeepEqual(got, []string{"mpc", "relay"}) {
		t.Fatalf("relay not advertised after the rest: %v", got)
	}
}
func TestServicesIndependentCapacityQuotaAndAuthentication(t *testing.T) {
	p := poolFixture(t, "codex", "x_read")
	if p.capacity() != 3 || !p.acquire("x_read") || p.acquire("x_read") {
		t.Fatal("X capacity not bounded")
	}
	p.finish("x_read", "x_rate_limited")
	if healthKind(t, p, "x_read").State != "exhausted" || !p.acquire("codex") {
		t.Fatal("X quota disabled Codex")
	}
	p.finish("codex", "")
	if healthKind(t, p, "codex").State != "ready" {
		t.Fatal("successful local proof status missing")
	}
	p.mu.Lock()
	p.entries["x_read"].restUntil = time.Now().Add(-time.Second)
	p.mu.Unlock()
	if !p.acquire("x_read") {
		t.Fatal("quota cooldown never recovered")
	}
	p.finish("x_read", "auth_required")
	if p.acquire("x_read") || !p.acquire("codex") {
		t.Fatal("authentication blocked wrong service")
	}
	p.finish("codex", "")
	if e := writePrivateFixture(p.config.XSession, []byte(`{"auth_token":"new-synthetic-session","ct0":"synthetic-csrf"}`), 0600); e != nil {
		t.Fatal(e)
	}
	if !p.acquire("x_read") {
		t.Fatal("changed local session did not recover")
	}
	p.finish("x_read", "")
	raw, _ := json.Marshal(p.health())
	if string(raw) == "" {
		t.Fatal("missing health")
	}
	for _, secret := range []string{"synthetic-auth", "synthetic-csrf", "new-synthetic-session"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("credential leaked in health")
		}
	}
}
func TestServiceSelectionAndConcurrentSlotClaims(t *testing.T) {
	p := poolFixture(t, "codex")
	if p.acquire("x_read") || healthKind(t, p, "x_read").State != "not_added" || p.capacity() != 2 {
		t.Fatal("disabled X served")
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p.acquire("codex") {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 2 || healthKind(t, p, "codex").InFlight != 2 {
		t.Fatal("shared slot race exceeded quota")
	}
	p.finish("codex", "")
	p.finish("codex", "report_pending")
	if healthKind(t, p, "codex").InFlight != 0 {
		t.Fatal("slots not released")
	}
}
func TestServiceMetadataDoesNotClaimAuthenticatedReadiness(t *testing.T) {
	p := poolFixture(t, "codex", "x_read")
	if healthKind(t, p, "codex").State != "configured" || healthKind(t, p, "x_read").State != "configured" {
		t.Fatal("configuration invented provider readiness")
	}
	makeFixturePublic(p.config.XSession)
	if healthKind(t, p, "x_read").State != "auth_required" || healthKind(t, p, "codex").State != "configured" {
		t.Fatal("unsafe session affected wrong service")
	}
	os.Remove(filepath.Join(p.config.CodexHome, "auth.json"))
	if healthKind(t, p, "codex").State != "auth_required" {
		t.Fatal("missing login appears configured")
	}
}

func TestServiceLimitsUseLocalConfigWithoutSharedSlices(t *testing.T) {
	p := poolFixture(t, "codex", "x_read")
	p.config.MaxInputBytes, p.config.MaxOutputTokens = 123, 456
	c := healthKind(t, p, "codex")
	x := healthKind(t, p, "x_read")
	if c.MaxInputBytes != 123 || c.MaxOutputTokens != 456 || len(c.Models) != len(config.AvailableModelsAt(time.Now())) || x.MaxInputBytes != 123 || x.MaxOutputTokens != 0 || len(x.Models) != 0 {
		t.Fatal("local limits not reported")
	}
	c.Models[0] = "caller-mutation"
	if healthKind(t, p, "codex").Models[0] != "gpt-6.1-sol" {
		t.Fatal("health modified runtime catalog")
	}
	disabled := healthKind(t, poolFixture(t, "x_read"), "codex")
	if disabled.MaxInputBytes != 0 || disabled.MaxOutputTokens != 0 || len(disabled.Models) != 0 {
		t.Fatal("disabled service advertised capabilities")
	}
}

// The accounts offered for warming at start are the usable X sessions only:
// the legacy session in single-account mode, each configured X account in
// managed mode, and none whose session file is unusable.
func TestWarmableXAccountsFollowConfigurationAndHealth(t *testing.T) {
	p := poolFixture(t, "codex", "x_read")
	if got := p.xAccounts(); len(got) != 1 || got[0].ID != "legacy" || got[0].Path != p.config.XSession {
		t.Fatalf("legacy warm list %+v", got)
	}
	if e := os.Chmod(p.config.XSession, 0644); e != nil {
		t.Fatal(e)
	}
	if runtime.GOOS != "windows" {
		if got := p.xAccounts(); len(got) != 0 {
			t.Fatalf("unusable legacy session offered for warming: %+v", got)
		}
	}
	m := multiPool(t)
	got := m.xAccounts()
	if len(got) != 2 || got[0].ID != "one" || got[1].ID != "two" || filepath.Base(got[0].Path) != "x_read-one" {
		t.Fatalf("managed warm list %+v", got)
	}
	for _, a := range got {
		if a.Path == "" || !filepath.IsAbs(a.Path) {
			t.Fatal("warm entry without an absolute session path")
		}
	}
}

func TestHeartbeatLeaseReferencesTrackExactOccupiedAccountsUntilRelease(t *testing.T) {
	p := multiPool(t)
	p.config.XAccountConcurrency = 1
	one, ok := p.acquireAccount("x_read")
	if !ok {
		t.Fatal("first account unavailable")
	}
	lease := coordinator.Lease{ServiceType: "x_read", JobID: "11111111-1111-4111-8111-111111111111", Attempt: "22222222-2222-4222-8222-222222222222", Fence: "33333333-3333-4333-8333-333333333333"}
	p.bindCoordinatorLease(one, lease)
	h := healthKind(t, p, "x_read")
	if h.Capacity != 2 || h.InFlight != 1 || len(h.ActiveLeases) != 1 || h.ActiveLeases[0].JobID != lease.JobID {
		t.Fatalf("occupied lease not represented exactly: %+v", h)
	}
	two, ok := p.acquireAccount("x_read")
	if !ok || two.xIdentity == one.xIdentity {
		t.Fatal("remaining authenticated lane unavailable")
	}
	wrongService := lease
	wrongService.ServiceType = "codex"
	p.bindCoordinatorLease(two, wrongService)
	p.bindCoordinatorLease(two, lease) // A duplicate job never provides a second match.
	opaque := lease
	opaque.JobID = "synthetic-legacy-job"
	p.bindCoordinatorLease(two, opaque)
	h = healthKind(t, p, "x_read")
	if h.InFlight != 2 || len(h.ActiveLeases) != 1 {
		t.Fatal("unknown or duplicate work incorrectly deduplicable")
	}
	raw, err := json.Marshal(p.health())
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{one.config.XSession, one.id, one.xIdentity, one.xStamp} {
		if len(private) > 3 && bytes.Contains(raw, []byte(private)) {
			t.Fatal("private account identity leaked in wire")
		}
	}
	p.finishAccount(one, "")
	h = healthKind(t, p, "x_read")
	if h.InFlight != 1 || len(h.ActiveLeases) != 0 {
		t.Fatal("completed lease reference remained occupied")
	}
	p.finishAccount(two, "report_pending")
	h = healthKind(t, p, "x_read")
	if h.InFlight != 0 || len(h.ActiveLeases) != 0 {
		t.Fatal("pending reporting was asserted as active local execution")
	}
}

func TestLegacyXAccountRespectsExplicitIdentityCeiling(t *testing.T) {
	prior := poolFixture(t, "x_read")
	c := prior.config
	c.XConcurrency = 2
	c.XAccountConcurrency = 1
	p := newServicePool(c)
	if h := healthKind(t, p, "x_read"); h.Capacity != 1 {
		t.Fatalf("legacy account advertised excess capacity: %+v", h)
	}
	one, ok := p.acquireAccount("x_read")
	if !ok {
		t.Fatal("legacy account unavailable")
	}
	if _, ok := p.acquireAccount("x_read"); ok {
		t.Fatal("legacy account bypassed identity ceiling")
	}
	p.finishAccount(one, "")
	if again, ok := p.acquireAccount("x_read"); !ok {
		t.Fatal("released legacy lane unavailable")
	} else {
		p.finishAccount(again, "")
	}
}

// A Codex quota failure rests only the Codex account that ran out. X keeps
// advertising and admitting work, and the node itself does not rest.
func TestCodexQuotaRestsOnlyItsAccountNotTheNode(t *testing.T) {
	if !restsNode(false, "capacity_unavailable") || restsNode(true, "capacity_unavailable") || restsNode(false, "x_rate_limited") || restsNode(false, "") {
		t.Fatal("node-wide rest applies outside an unpooled capacity failure")
	}
	p := poolFixture(t, "codex", "x_read")
	codex, ok := p.acquireAccount("codex")
	if !ok {
		t.Fatal("codex account unavailable")
	}
	p.finishAccount(codex, "capacity_unavailable")
	if h := healthKind(t, p, "codex"); h.State != "exhausted" || h.Capacity != 0 || h.LastErrorCode != "capacity_unavailable" {
		t.Fatalf("quota-limited codex advertised %+v", h)
	}
	if _, ok := p.acquireAccount("codex"); ok {
		t.Fatal("quota-limited codex account admitted work")
	}
	if h := healthKind(t, p, "x_read"); (h.State != "configured" && h.State != "ready") || h.Capacity < 1 {
		t.Fatalf("codex quota blocked x_read: %+v", h)
	}
	x, ok := p.acquireAccount("x_read")
	if !ok {
		t.Fatal("codex quota blocked x_read admission")
	}
	p.finishAccount(x, "")
}
