package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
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

func TestAccountRegistryAllowsThirtyTwoXAndRedditAccounts(t *testing.T) {
	dir := t.TempDir()
	registry := accountFile{Version: 1, Accounts: []providerAccount{}}
	for i := 1; i <= 32; i++ {
		for _, account := range []struct{ service, prefix string }{{"x_read", "x"}, {"reddit_read", "r"}} {
			id := fmt.Sprintf("%s%02d", account.prefix, i)
			registry.Accounts = append(registry.Accounts, providerAccount{ID: id, Service: account.service, Path: filepath.Join(dir, id+".json"), Concurrency: 1})
		}
	}
	if !validAccounts(registry) {
		t.Fatal("32 X and 32 Reddit accounts rejected")
	}
	raw, err := json.Marshal(registry)
	if err != nil || len(raw) > maxAccountsBytes {
		t.Fatal("64-account registry exceeds its serialized bound", len(raw), err)
	}
	for _, account := range []providerAccount{
		{ID: "x33", Service: "x_read", Path: filepath.Join(dir, "x33.json"), Concurrency: 1},
		{ID: "r33", Service: "reddit_read", Path: filepath.Join(dir, "r33.json"), Concurrency: 1},
	} {
		over := registry
		over.Accounts = append(append([]providerAccount(nil), registry.Accounts...), account)
		if validAccounts(over) {
			t.Fatal("33rd account accepted", account.Service)
		}
	}
}
