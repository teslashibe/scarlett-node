package main

import (
	"bytes"
	"encoding/json"
	"github.com/teslashibe/scarlett-node/internal/worker"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalReadEvidence(t *testing.T) {
	d := privateTestDir(t)
	r := worker.XReads{Search: &worker.XRead{HTTP: 404, At: 123}}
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
