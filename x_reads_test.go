package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/worker"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalReadEvidence(t *testing.T) {
	d := privateTestDir(t)
	r := worker.ProviderReads{Search: &worker.ProviderRead{HTTP: 404, At: 123}}
	s := runtimeStatus{Accounts: []accountStatus{{ID: "x01", Service: "x_read", Reads: &r}}}
	if err := saveRuntimeStatus(d, s); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(d, "status.json"))
	if err != nil || bytes.Contains(raw, []byte("reads")) {
		t.Fatal("rollback incompatible status")
	}
	var got runtimeStatus
	if json.Unmarshal(raw, &got) != nil {
		t.Fatal("status")
	}
	loadReads(d, &got)
	if got.Accounts[0].Reads == nil || got.Accounts[0].Reads.Search.HTTP != 404 {
		t.Fatal("missing observation")
	}
	got.Accounts[0].Reads = nil
	got.UpdatedAt = got.UpdatedAt.Add(time.Second)
	loadReads(d, &got)
	if got.Accounts[0].Reads != nil {
		t.Fatal("stale evidence")
	}
}

func TestFullRegistryReadStatus(t *testing.T) {
	d := privateTestDir(t)
	s := runtimeStatus{Version: coordinator.Version, NodeID: "test-node", State: "running"}
	for _, service := range []string{"codex", "x_read", "reddit_read"} {
		for n := 0; n < maxProviderAccounts; n++ {
			a := accountStatus{ID: fmt.Sprintf("same-local-account-id-%02d", n), Service: service, State: "ready", Capacity: 1, RestUntil: time.Now().UTC()}
			if service != "codex" {
				r := &worker.ProviderRead{HTTP: 200, Served: true, At: time.Now().Unix()}
				a.Username = "test_user"
				if service == "x_read" {
					a.Reads = &worker.ProviderReads{Search: r, Profile: r, Post: r, Thread: r}
				} else {
					a.Reads = &worker.ProviderReads{Search: &worker.ProviderRead{HTTP: 403, At: r.At}, SubredditSearch: r, SubredditListing: r, PostInfo: r, PostComments: r}
				}
			}
			s.Accounts = append(s.Accounts, a)
		}
	}
	if err := saveRuntimeStatus(d, s); err != nil {
		t.Fatal(err)
	}
	got := readStatus(t, d)
	if len(got.Accounts) != len(s.Accounts) {
		t.Fatal("status truncated")
	}
	for _, row := range got.Accounts {
		switch row.Service {
		case "codex":
			if row.Reads != nil {
				t.Fatal("unexpected results")
			}
		case "x_read":
			if row.Reads == nil || row.Reads.Search.HTTP != 200 || row.Reads.Thread == nil {
				t.Fatal("lost X evidence")
			}
		case "reddit_read":
			if row.Reads == nil || row.Reads.Search.HTTP != 403 || row.Reads.PostComments == nil {
				t.Fatal("lost Reddit evidence")
			}
		}
	}
}
