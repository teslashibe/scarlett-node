package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

func TestXPoolAdmitsTwentyAccounts(t *testing.T) {
	p := poolFixture(t, "x_read")
	p.config.XConcurrency = 32
	p.entries["x_read"].capacity = 32
	f := accountFile{Version: 1, Accounts: []providerAccount{}}
	for i := 1; i <= 20; i++ {
		id := fmt.Sprintf("x%02d", i)
		path := filepath.Join(p.config.StateDir, id+".json")
		writePrivateFixture(path, []byte(`{"auth_token":"synthetic-`+id+`","ct0":"csrf"}`), 0600)
		f.Accounts = append(f.Accounts, providerAccount{ID: id, Service: "x_read", Path: path, Concurrency: 1})
	}
	saveAccountFixture(t, p, f)
	for i, account := range f.Accounts {
		saveVerifiedXFixture(t, p, account.Path, fmt.Sprintf("%d", i+1), "fixture_"+account.ID)
	}
	leases := []*accountLease{}
	for range 20 {
		lease, ok := p.acquireAccount("x_read")
		if !ok {
			t.Fatal("20-account X pool exhausted early", len(leases))
		}
		leases = append(leases, lease)
	}
	seen := map[string]bool{}
	for _, lease := range leases {
		if seen[lease.id] {
			t.Fatal("X account selected twice", lease.id)
		}
		seen[lease.id] = true
		p.finishAccount(lease, "")
	}
}

func TestAccountRegistryAllowsThirtyTwoXAndOneHundredRedditAccounts(t *testing.T) {
	dir := t.TempDir()
	registry := accountFile{Version: 1, Accounts: []providerAccount{}}
	for i := 1; i <= 32; i++ {
		for _, account := range []struct{ service, prefix string }{{"codex", "c"}, {"x_read", "x"}} {
			id := fmt.Sprintf("%s%02d", account.prefix, i)
			registry.Accounts = append(registry.Accounts, providerAccount{ID: id, Service: account.service, Path: filepath.Join(dir, id+".json"), Concurrency: 1})
		}
	}
	for i := 1; i <= 100; i++ {
		id := fmt.Sprintf("r%03d", i)
		registry.Accounts = append(registry.Accounts, providerAccount{ID: id, Service: "reddit_read", Path: filepath.Join(dir, id+".json"), Concurrency: 1})
	}
	if !validAccounts(registry) {
		t.Fatal("32 Codex, 32 X and 100 Reddit accounts rejected")
	}
	raw, err := json.Marshal(registry)
	if err != nil || len(raw) > maxAccountsBytes {
		t.Fatal("164-account registry exceeds its serialized bound", len(raw), err)
	}
	for _, account := range []providerAccount{
		{ID: "c33", Service: "codex", Path: filepath.Join(dir, "c33.json"), Concurrency: 1},
		{ID: "x33", Service: "x_read", Path: filepath.Join(dir, "x33.json"), Concurrency: 1},
		{ID: "r101", Service: "reddit_read", Path: filepath.Join(dir, "r101.json"), Concurrency: 1},
	} {
		over := registry
		over.Accounts = append(append([]providerAccount(nil), registry.Accounts...), account)
		if validAccounts(over) {
			t.Fatal("over-limit account accepted", account.Service, account.ID)
		}
	}
}

func TestConfigKeepsRedditAndOtherServicesConcurrencyAtThirtyTwo(t *testing.T) {
	dir := t.TempDir()
	base := func(t *testing.T) {
		t.Helper()
		t.Setenv("SCARLETT_COORDINATOR", "https://network.scarlett.ai")
		t.Setenv("SCARLETT_PROFILE", "standard")
		t.Setenv("SCARLETT_EXECUTOR", config.ExecutorServices)
		t.Setenv("SCARLETT_SERVICES", "codex,x_read,reddit_read,web")
		t.Setenv("SCARLETT_VERIFIER", "verifier.scarlett.ai:7047")
		t.Setenv("SCARLETT_PROVER", "scarlett-prover")
		t.Setenv("SCARLETT_STATE_DIR", dir)
		t.Setenv("SCARLETT_ACCOUNTS_FILE", filepath.Join(dir, "accounts.json"))
	}
	for _, valid := range []string{"1", "32"} {
		t.Run("reddit_"+valid, func(t *testing.T) {
			base(t)
			t.Setenv("SCARLETT_REDDIT_CONCURRENCY", valid)
			t.Setenv("SCARLETT_X_CONCURRENCY", "32")
			t.Setenv("SCARLETT_CODEX_CONCURRENCY", "32")
			t.Setenv("SCARLETT_WEB_CONCURRENCY", "32")
			cfg, err := config.Load()
			if err != nil {
				t.Fatalf("expected reddit concurrency %s to load: %v", valid, err)
			}
			if cfg.XConcurrency != 32 || cfg.CodexConcurrency != 32 || cfg.WebConcurrency != 32 {
				t.Fatalf("unexpected non-reddit concurrencies: %+v", cfg)
			}
		})
	}
	for _, tc := range []struct {
		name  string
		env   string
		value string
	}{
		{"reddit_0", "SCARLETT_REDDIT_CONCURRENCY", "0"},
		{"reddit_33", "SCARLETT_REDDIT_CONCURRENCY", "33"},
		{"x_33", "SCARLETT_X_CONCURRENCY", "33"},
		{"codex_33", "SCARLETT_CODEX_CONCURRENCY", "33"},
		{"web_33", "SCARLETT_WEB_CONCURRENCY", "33"},
		{"x_account_33", "SCARLETT_X_ACCOUNT_CONCURRENCY", "33"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base(t)
			t.Setenv(tc.env, tc.value)
			if _, err := config.Load(); err == nil {
				t.Fatalf("expected %s=%s to be rejected", tc.env, tc.value)
			}
		})
	}
}

func TestRedditAccountsCLIAllowsOneHundredAndRejects101AndDuplicateWithoutReplacing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("SCARLETT_STATE_DIR", dir)
	t.Setenv("SCARLETT_ACCOUNTS_FILE", filepath.Join(dir, "accounts.json"))
	verifier := func(_ context.Context, session worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		return worker.VerifiedRedditIdentity{
			ID:       "t2_" + session.Username,
			Username: session.Username,
		}, nil
	}
	for i := 1; i <= 100; i++ {
		id := fmt.Sprintf("r%03d", i)
		user := fmt.Sprintf("user%03d", i)
		cred := fmt.Sprintf(`{"username":"%s","token":"tok-%s","cookies":{"token_v2":"tok-%s","reddit_session":"sess-%s","csrf_token":"csrf-%s"}}`, user, id, id, id, id)
		var out bytes.Buffer
		if err := accountsCommandWithVerifiers([]string{"connect", "reddit_read", id, "1"}, bytes.NewBufferString(cred), &out, nil, verifier); err != nil {
			t.Fatalf("connect %s failed: %v (%s)", id, err, out.String())
		}
	}
	var listOut bytes.Buffer
	if err := accountsCommandWithVerifiers([]string{"list"}, nil, &listOut, nil, verifier); err != nil {
		t.Fatalf("list failed: %v", err)
	}
	var listed []struct {
		ID       string `json:"id"`
		Service  string `json:"service"`
		Username string `json:"username"`
	}
	if err := json.Unmarshal(listOut.Bytes(), &listed); err != nil || len(listed) != 100 {
		t.Fatalf("expected 100 listed Reddit accounts, got %d (err=%v)", len(listed), err)
	}
	// 101st account is rejected without replacing any existing session.
	var overOut bytes.Buffer
	overCred := `{"username":"user101","token":"tok-101","cookies":{"token_v2":"tok-101","reddit_session":"sess-101","csrf_token":"csrf-101"}}`
	if err := accountsCommandWithVerifiers([]string{"connect", "reddit_read", "r101", "1"}, bytes.NewBufferString(overCred), &overOut, nil, verifier); err == nil {
		t.Fatal("101st Reddit account was accepted")
	}
	// Removing r100 frees a slot, then attempting to connect a duplicate identity (user001) is rejected and preserves r001.
	var rmOut bytes.Buffer
	if err := accountsCommandWithVerifiers([]string{"remove", "reddit_read", "r100"}, nil, &rmOut, nil, verifier); err != nil {
		t.Fatalf("remove r100 failed: %v", err)
	}
	r001Path := filepath.Join(dir, "accounts", "reddit_read-r001", "session.json")
	before, err := readLocalFile(r001Path, 65536)
	if err != nil {
		t.Fatalf("read r001 before duplicate: %v", err)
	}
	var dupOut bytes.Buffer
	dupCred := `{"username":"user001","token":"tok-dup","cookies":{"token_v2":"tok-dup","reddit_session":"sess-dup","csrf_token":"csrf-dup"}}`
	if err := accountsCommandWithVerifiers([]string{"connect", "reddit_read", "rdup", "1"}, bytes.NewBufferString(dupCred), &dupOut, nil, verifier); err == nil {
		t.Fatal("duplicate Reddit identity was accepted")
	}
	after, err := readLocalFile(r001Path, 65536)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("duplicate rejection altered existing r001 session")
	}
}
