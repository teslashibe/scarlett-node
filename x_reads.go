package main

import (
	"encoding/json"
	"github.com/teslashibe/scarlett-node/internal/worker"
	"path/filepath"
	"time"
)

// Previous releases strictly decode status.json. Keep optional evidence in
// a separate private file and join only the exact same heartbeat.
type readSnapshot struct {
	At       time.Time
	Accounts map[string]*worker.ProviderReads
}

func saveReads(dir string, s *runtimeStatus) {
	snap := readSnapshot{s.UpdatedAt, map[string]*worker.ProviderReads{}}
	s.Accounts = append([]accountStatus(nil), s.Accounts...)
	for i, a := range s.Accounts {
		if (a.Service == "x_read" || a.Service == "reddit_read") && a.Reads != nil {
			snap.Accounts[a.Service+":"+a.ID] = a.Reads
		}
		s.Accounts[i].Reads = nil
	}
	if len(snap.Accounts) > 0 {
		if data, err := json.Marshal(snap); err == nil {
			_ = writeLocalFile(dir, "x-reads.json", data)
		}
	}
}
func loadReads(dir string, s *runtimeStatus) {
	data, err := readLocalFile(filepath.Join(dir, "x-reads.json"), 64<<10)
	var snap readSnapshot
	if err != nil || json.Unmarshal(data, &snap) != nil || !snap.At.Equal(s.UpdatedAt) {
		return
	}
	for i, a := range s.Accounts {
		if a.Service == "x_read" || a.Service == "reddit_read" {
			s.Accounts[i].Reads = snap.Accounts[a.Service+":"+a.ID]
		}
	}
}
