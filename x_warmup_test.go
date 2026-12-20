package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/teslashibe/scarlett-node/internal/worker"
	x "github.com/teslashibe/x-go"
)

func TestXWarmupStagesAndCaps(t *testing.T) {
	p := multiPool(t)
	// Enroll account "one" (identity "123") at a fixed UTC hour boundary.
	base := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	if err := enrollXAccountWarmup(p.config.StateDir, "123", base, false); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.refresh(base)
	a := p.accounts["x_read:one"]
	p.mu.Unlock()

	// Stage 0: cooloff (< 4h) holds all operations and silences keeper.
	t0 := base.Add(1 * time.Hour)
	p.mu.Lock()
	for _, op := range []string{"", "search", "profile", "post", "thread"} {
		at := p.xWarmupReadyAt("123", op, t0)
		if !at.Equal(base.Add(4 * time.Hour)) {
			t.Fatalf("stage 0 op=%q readyAt=%v want %v", op, at, base.Add(4*time.Hour))
		}
	}
	if gap := p.xWarmupStageGap("123", t0); gap != 8*time.Second {
		t.Fatalf("stage 0 gap=%v want 8s", gap)
	}
	stage, day, dayReads, dayLimit := p.xWarmupTelemetry("123", t0)
	if stage != "cooloff" || day != 1 || dayReads != 0 || dayLimit != 0 {
		t.Fatalf("stage 0 telemetry=(%q,%d,%d,%d)", stage, day, dayReads, dayLimit)
	}
	p.mu.Unlock()

	// Verify Stage 0 keeper silence against real clock using a freshly enrolled account.
	now := time.Now().UTC()
	if err := enrollXAccountWarmup(p.config.StateDir, "456", now.Add(-1*time.Hour), false); err != nil {
		t.Fatal(err)
	}
	for _, acc := range p.xAccounts() {
		if acc.ID == "two" {
			t.Fatal("Stage 0 cooloff account leaked into xAccounts()")
		}
	}
	if p.xRefreshAllowed(p.accounts["x_read:two"].spec.Path) {
		t.Fatal("Stage 0 cooloff account allowed refresh")
	}

	// Stage 1: light_reads (4h..72h) blocks search, allows profile/post/thread up to 4/hr and 20/day.
	t1 := base.Add(5 * time.Hour)
	p.mu.Lock()
	if at := p.xWarmupReadyAt("123", "search", t1); !at.Equal(base.Add(72 * time.Hour)) {
		t.Fatalf("stage 1 search readyAt=%v want %v", at, base.Add(72*time.Hour))
	}
	if at := p.xWarmupReadyAt("123", "profile", t1); !at.IsZero() {
		t.Fatalf("stage 1 profile unexpectedly held until %v", at)
	}
	if gap := p.xWarmupStageGap("123", t1); gap != 8*time.Second {
		t.Fatalf("stage 1 gap=%v want 8s", gap)
	}
	if p.xFirstReadAt(a, t1, p.xReadyAt(a, t1)).After(t1) {
		t.Fatal("stage 1 should have runnable light reads")
	}
	p.mu.Unlock()

	// 4 reads in one UTC hour hit Stage 1 hourly cap.
	for i := 0; i < 4; i++ {
		p.observeXOutcomeAt("123", "profile", "served", 1, t1.Add(time.Duration(i)*time.Minute))
	}
	p.mu.Lock()
	nextHour := time.Unix(((t1.Unix()/3600)+1)*3600, 0).UTC()
	if at := p.xWarmupReadyAt("123", "profile", t1.Add(10*time.Minute)); !at.Equal(nextHour) {
		t.Fatalf("stage 1 hourly cap readyAt=%v want %v", at, nextHour)
	}
	p.mu.Unlock()

	// Advance across 4 more hours (total 20 reads in same UTC day) -> daily cap.
	for h := 1; h <= 4; h++ {
		th := t1.Add(time.Duration(h) * time.Hour)
		for i := 0; i < 4; i++ {
			p.observeXOutcomeAt("123", "post", "served", 1, th.Add(time.Duration(i)*time.Minute))
		}
	}
	t1Late := t1.Add(5 * time.Hour)
	p.mu.Lock()
	nextDay := time.Unix(((t1Late.Unix()/86400)+1)*86400, 0).UTC()
	if at := p.xWarmupReadyAt("123", "profile", t1Late); !at.Equal(nextDay) {
		t.Fatalf("stage 1 daily cap readyAt=%v want %v", at, nextDay)
	}
	stage, day, dayReads, dayLimit = p.xWarmupTelemetry("123", t1Late)
	if stage != "light_reads" || day != 1 || dayReads != 20 || dayLimit != 20 {
		t.Fatalf("stage 1 telemetry=(%q,%d,%d,%d)", stage, day, dayReads, dayLimit)
	}
	p.mu.Unlock()

	// Stage 2: graduated_search (72h..7d) allows 3 searches/hr, 10 reads/hr, 60/day, 4s gap.
	t2 := base.Add(73 * time.Hour)
	p.mu.Lock()
	if at := p.xWarmupReadyAt("123", "search", t2); !at.IsZero() {
		t.Fatalf("stage 2 search unexpectedly held: %v", at)
	}
	if gap := p.xWarmupStageGap("123", t2); gap != 4*time.Second {
		t.Fatalf("stage 2 gap=%v want 4s", gap)
	}
	p.mu.Unlock()
	for i := 0; i < 3; i++ {
		p.observeXOutcomeAt("123", "search", "served", 1, t2.Add(time.Duration(i)*time.Minute))
	}
	p.mu.Lock()
	nextHour2 := time.Unix(((t2.Unix()/3600)+1)*3600, 0).UTC()
	if at := p.xWarmupReadyAt("123", "search", t2.Add(5*time.Minute)); !at.Equal(nextHour2) {
		t.Fatalf("stage 2 search cap readyAt=%v want %v", at, nextHour2)
	}
	if at := p.xWarmupReadyAt("123", "profile", t2.Add(5*time.Minute)); !at.IsZero() {
		t.Fatalf("stage 2 profile should still be runnable at 3/10 reads, got %v", at)
	}
	p.mu.Unlock()

	// Stage 3: seasoned (>= 7d) allows 30/hr, 240/day, 2500ms gap.
	t3 := base.Add(7*24*time.Hour + time.Hour)
	p.mu.Lock()
	if gap := p.xWarmupStageGap("123", t3); gap != 2500*time.Millisecond {
		t.Fatalf("stage 3 gap=%v want 2500ms", gap)
	}
	stage, day, _, dayLimit = p.xWarmupTelemetry("123", t3)
	if stage != "seasoned" || day != 8 || dayLimit != 240 {
		t.Fatalf("stage 3 telemetry=(%q,%d,%d)", stage, day, dayLimit)
	}
	p.mu.Unlock()
}

func TestXWarmupStage2FirstStrikeDemotionPersistsAcrossRestart(t *testing.T) {
	p := multiPool(t)
	base := time.Now().UTC().Add(-80 * time.Hour) // Stage 2 (graduated_search)
	if err := enrollXAccountWarmup(p.config.StateDir, "123", base, false); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p.observeXOutcomeAt("123", "search", "search_gate_suspended", 1, now)

	// Reload into a fresh pool pointing to the same StateDir to verify restart durability.
	restarted := newServicePool(p.config)
	restarted.mu.Lock()
	restarted.refresh(now.Add(time.Minute))
	stage, _, _, dayLimit := restarted.xWarmupTelemetry("123", now.Add(time.Minute))
	searchAt := restarted.xWarmupReadyAt("123", "search", now.Add(time.Minute))
	profileAt := restarted.xWarmupReadyAt("123", "profile", now.Add(time.Minute))
	restarted.mu.Unlock()

	if stage != "light_reads" || dayLimit != 20 {
		t.Fatalf("expected demotion to light_reads across restart, got stage=%q dayLimit=%d", stage, dayLimit)
	}
	if searchAt.Before(now.Add(47 * time.Hour)) {
		t.Fatalf("expected 48h search rest across restart, got %v", searchAt)
	}
	if !profileAt.IsZero() {
		t.Fatalf("expected profile to remain runnable after search gate demotion, got %v", profileAt)
	}
}

func TestXWarmupStage2Search404AndCooldowns(t *testing.T) {
	p := multiPool(t)
	base := time.Now().UTC().Add(-80 * time.Hour) // Stage 2
	if err := enrollXAccountWarmup(p.config.StateDir, "123", base, false); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	// Single search_404 does not demote; a served search resets the miss counter.
	p.observeXOutcomeAt("123", "search", "search_404", 1, now)
	p.observeXOutcomeAt("123", "search", "served", 1, now.Add(time.Second))
	p.observeXOutcomeAt("123", "search", "search_404", 1, now.Add(2*time.Second))
	p.mu.Lock()
	stage, _, _, _ := p.xWarmupTelemetry("123", now.Add(3*time.Second))
	p.mu.Unlock()
	if stage != "graduated_search" {
		t.Fatalf("served search did not reset search_404 counter; stage=%q", stage)
	}

	// Second consecutive search_404 demotes for 48h.
	p.observeXOutcomeAt("123", "search", "search_404", 1, now.Add(4*time.Second))
	p.mu.Lock()
	stage, _, _, _ = p.xWarmupTelemetry("123", now.Add(5*time.Second))
	p.mu.Unlock()
	if stage != "light_reads" {
		t.Fatalf("2 consecutive search_404 did not demote; stage=%q", stage)
	}

	// Stage 1 rate_limited triggers 24h identity cooldown.
	p.observeXOutcomeAt("123", "profile", "rate_limited", 1, now.Add(6*time.Second))
	p.mu.Lock()
	cd := p.xCooldowns["123"]
	p.mu.Unlock()
	if cd.Until.Before(now.Add(23 * time.Hour)) {
		t.Fatalf("Stage 1 rate_limited did not record 24h cooldown: %+v", cd)
	}
}

func TestXWarmupStage3UnenrolledSearchGatePersists24h(t *testing.T) {
	p := multiPool(t)
	now := time.Now().UTC()
	// Account "123" is NOT enrolled in x-warmup.json initially.
	p.observeXOutcomeAt("123", "search", "search_gate_suspended", 1, now)

	// Reload into a new pool and verify 24h search rest + Aged=true (stays Stage 3).
	restarted := newServicePool(p.config)
	restarted.mu.Lock()
	restarted.refresh(now.Add(time.Minute))
	stage, _, _, dayLimit := restarted.xWarmupTelemetry("123", now.Add(time.Minute))
	searchAt := restarted.xWarmupReadyAt("123", "search", now.Add(time.Minute))
	profileAt := restarted.xWarmupReadyAt("123", "profile", now.Add(time.Minute))
	restarted.mu.Unlock()

	if stage != "seasoned" || dayLimit != 240 {
		t.Fatalf("pre-existing account should stay seasoned, got stage=%q dayLimit=%d", stage, dayLimit)
	}
	if searchAt.Before(now.Add(23*time.Hour)) || searchAt.After(now.Add(25*time.Hour)) {
		t.Fatalf("expected 24h search rest, got %v", searchAt)
	}
	if !profileAt.IsZero() {
		t.Fatalf("expected profile runnable during Stage 3 search rest, got %v", profileAt)
	}
}

func TestXAccountCLIAgedFlagAndCleanSavedSession(t *testing.T) {
	dir := privateTestDir(t)
	t.Setenv("SCARLETT_STATE_DIR", dir)
	t.Setenv("SCARLETT_ACCOUNTS_FILE", filepath.Join(dir, "accounts.json"))
	verify := func(context.Context, x.Session) (worker.VerifiedXIdentity, error) {
		return worker.VerifiedXIdentity{ID: "987654", Username: "aged_user"}, nil
	}
	var out bytes.Buffer
	// Connect with --aged, an input proxy that must be stripped, and empty UA that must default.
	err := accountsCommandWithVerifier(
		[]string{"connect", "x_read", "aged1", "1", "--aged"},
		strings.NewReader(`{"auth_token":"synthetic-tok","ct0":"synthetic-ct0","proxy":"http://user:pass@proxy.example:8080"}`),
		&out,
		verify,
	)
	if err != nil {
		t.Fatalf("connect --aged failed: %v (%s)", err, out.String())
	}
	sessionPath := filepath.Join(dir, "accounts", "x_read-aged1", "session.json")
	raw, err := readLocalFile(sessionPath, 65536)
	if err != nil {
		t.Fatal(err)
	}
	var saved x.Session
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Proxy != "" {
		t.Fatalf("saved session leaked proxy on disk: %q", saved.Proxy)
	}
	if saved.UserAgent != defaultXChromeUA {
		t.Fatalf("saved session missing default Chrome UA: %q", saved.UserAgent)
	}
	wf, err := loadXWarmupFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := wf.Accounts["987654"]
	if !ok || !rec.Aged || rec.FirstVerifiedAt.IsZero() {
		t.Fatalf("aged enrollment missing or invalid: %+v", rec)
	}

	// Verify reconnect --aged upgrades an existing non-aged account without resetting FirstVerifiedAt.
	verify2 := func(context.Context, x.Session) (worker.VerifiedXIdentity, error) {
		return worker.VerifiedXIdentity{ID: "111222", Username: "fresh_user"}, nil
	}
	out.Reset()
	if err := accountsCommandWithVerifier(
		[]string{"connect", "x_read", "fresh1", "1"},
		strings.NewReader(`{"auth_token":"synthetic-tok2","ct0":"synthetic-ct02"}`),
		&out,
		verify2,
	); err != nil {
		t.Fatalf("connect fresh failed: %v", err)
	}
	wf, _ = loadXWarmupFile(dir)
	origFirst := wf.Accounts["111222"].FirstVerifiedAt
	if wf.Accounts["111222"].Aged {
		t.Fatal("fresh account should not be aged")
	}
	out.Reset()
	if err := accountsCommandWithVerifier(
		[]string{"reconnect", "x_read", "fresh1", "--aged"},
		strings.NewReader(`{"auth_token":"synthetic-tok2-new","ct0":"synthetic-ct02-new"}`),
		&out,
		verify2,
	); err != nil {
		t.Fatalf("reconnect --aged failed: %v (%s)", err, out.String())
	}
	wf, _ = loadXWarmupFile(dir)
	if !wf.Accounts["111222"].Aged || !wf.Accounts["111222"].FirstVerifiedAt.Equal(origFirst) {
		t.Fatalf("reconnect --aged should upgrade without resetting FirstVerifiedAt: %+v vs %v", wf.Accounts["111222"], origFirst)
	}
}

func TestXAccountPoolLRUSelection(t *testing.T) {
	p := multiPool(t)
	statuses := p.accountStatus()
	configuredCount := 0
	for _, s := range statuses {
		if s.Service == "x_read" && s.State == "configured" && s.Capacity == 1 {
			configuredCount++
		}
	}
	if configuredCount != 2 {
		t.Fatalf("expected both stamp-verified X accounts configured and leasable at startup, got %+v", statuses)
	}

	// Initial zero-lastUsed acquisitions preserve round-robin order: one, then two.
	l1, ok := p.acquireAccount("x_read")
	if !ok || l1.id != "one" {
		t.Fatalf("first lease=%v ok=%v want one", l1, ok)
	}
	if l1.config.XMinGap != 2500*time.Millisecond || l1.config.ObserveXOutcome == nil {
		t.Fatalf("lease missing XMinGap or ObserveXOutcome: gap=%v cb=%v", l1.config.XMinGap, l1.config.ObserveXOutcome != nil)
	}
	p.finishAccount(l1, "")

	l2, ok := p.acquireAccount("x_read")
	if !ok || l2.id != "two" {
		t.Fatalf("second lease=%v ok=%v want two", l2, ok)
	}
	p.finishAccount(l2, "")

	// Force account "one" to have an older lastUsed than "two", even when p.next points to "two".
	p.mu.Lock()
	p.accounts["x_read:one"].lastUsed = time.Now().Add(-10 * time.Minute)
	p.accounts["x_read:two"].lastUsed = time.Now().Add(-1 * time.Minute)
	p.next["x_read"] = 1 // points to "two"
	p.mu.Unlock()

	l3, ok := p.acquireAccount("x_read")
	if !ok || l3.id != "one" {
		t.Fatalf("LRU did not pick oldest lastUsed account: got %v ok=%v want one", l3, ok)
	}
	p.finishAccount(l3, "")
}

func TestXWarmupMalformedFileFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"invalid_json", `{not-json`},
		{"unknown_field", `{"version":1,"accounts":{},"extra":1}`},
		{"duplicate_key", `{"version":1,"accounts":{"123":{"first_verified_at":"2026-06-01T00:00:00Z"},"123":{"first_verified_at":"2026-06-01T00:00:00Z"}}}`},
		{"non_numeric_id", `{"version":1,"accounts":{"abc":{"first_verified_at":"2026-06-01T00:00:00Z"}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := multiPool(t)
			if err := os.WriteFile(xWarmupPath(p.config.StateDir), []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, ok := p.acquireAccount("x_read"); ok {
				t.Fatal("malformed x-warmup.json did not fail closed on acquire")
			}
			for _, s := range p.accountStatus() {
				if s.Service == "x_read" && s.State != "unreachable" {
					t.Fatalf("malformed x-warmup.json account state=%q want unreachable", s.State)
				}
			}
		})
	}
}
