package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/teslashibe/scarlett-node/internal/attempts"
	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/diagnostics"
	"github.com/teslashibe/scarlett-node/internal/localfs"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

type runtimeStatus struct {
	Accounts           []accountStatus             `json:"accounts,omitempty"`
	JournalCapacity    *attempts.Capacity          `json:"journal_capacity,omitempty"`
	Version            string                      `json:"version"`
	State              string                      `json:"state"`
	NodeID             string                      `json:"node_id,omitempty"`
	UpdatedAt          time.Time                   `json:"updated_at"`
	LastHeartbeatAt    time.Time                   `json:"last_heartbeat_at"`
	InFlight           int                         `json:"in_flight"`
	UnresolvedAttempts int                         `json:"unresolved_attempts"`
	Services           []coordinator.ServiceHealth `json:"services"`
	DrainRequested     bool                        `json:"drain_requested"`

	RelayHalted bool `json:"relay_halted,omitempty"`

	RelayRestUntil *time.Time `json:"relay_rest_until,omitempty"`

	JournalFull bool `json:"journal_full,omitempty"`

	WebLimit *webLimitStatus `json:"web_limit,omitempty"`

	Release         string `json:"release"`
	LatestRelease   string `json:"latest_release,omitempty"`
	UpdateAvailable bool   `json:"update_available,omitempty"`
	UpdateRequired  bool   `json:"update_required,omitempty"`

	LastHeartbeatOKAt   *time.Time `json:"last_heartbeat_ok_at,omitempty"`
	HeartbeatErrorClass string     `json:"heartbeat_error_class,omitempty"`

	DispatchHealth *coordinator.NodeHealth `json:"dispatch_health,omitempty"`

	HeartbeatDiagnostics *heartbeatDiagnostics `json:"heartbeat_diagnostics,omitempty"`
}

type heartbeatDiagnostics struct {
	Polls    int64 `json:"polls"`
	Failures int64 `json:"failures"`

	LastPollMS int64 `json:"last_poll_ms"`
	RTTMS      int64 `json:"rtt_ms"`

	Reconnects        int64 `json:"reconnects"`
	AvailabilityPosts int64 `json:"availability_posts"`
	Goodbyes          int64 `json:"goodbyes"`
	RejectedOffers    int64 `json:"rejected_offers"`
	Sleeps            int64 `json:"sleeps"`
	Wakes             int64 `json:"wakes"`

	LastWakeAt *time.Time `json:"last_wake_at,omitempty"`
	LastWake   string     `json:"last_wake,omitempty"`
}

func (d *heartbeatDiagnostics) valid() bool {
	if d == nil {
		return true
	}
	for _, n := range []int64{d.Polls, d.Failures, d.LastPollMS, d.RTTMS, d.Reconnects, d.AvailabilityPosts, d.Goodbyes, d.RejectedOffers, d.Sleeps, d.Wakes} {
		if n < 0 {
			return false
		}
	}
	switch d.LastWake {
	case "", "owner", "clock_jump", "timeout":
	default:
		return false
	}
	return (d.LastWake == "") == (d.LastWakeAt == nil)
}

func validHeartbeatStatus(s runtimeStatus) bool {
	if s.HeartbeatErrorClass != "" && !validErrorClass(s.HeartbeatErrorClass) {
		return false
	}
	if h := s.DispatchHealth; h != nil && (h.MissedStreak < 0 || h.MissedStreak > maxMissedStreak) {
		return false
	}
	return s.HeartbeatDiagnostics.valid()
}

const maxMissedStreak = 32767

func validErrorClass(class string) bool {
	if len(class) > 64 {
		return false
	}
	for _, r := range class {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return class != ""
}

func (s *runtimeStatus) observeRelease(notice coordinator.ReleaseNotice, ok bool) {
	if !ok {
		return
	}
	if notice.Required && !s.UpdateRequired {
		fmt.Fprintf(os.Stderr, "release: update required; the coordinator offers %s no new jobs (latest %s)\n", coordinator.NodeRelease, notice.Latest)
	} else if notice.UpdateAvailable() && !notice.Required && notice.Latest != s.LatestRelease {
		fmt.Fprintf(os.Stderr, "release: Scarlett Node %s is available (running %s)\n", notice.Latest, coordinator.NodeRelease)
	}
	s.LatestRelease = notice.Latest
	s.UpdateAvailable = notice.UpdateAvailable()
	s.UpdateRequired = notice.Required
}

func (s *runtimeStatus) observeDispatch(h coordinator.NodeHealth, now time.Time) {
	h.MissedStreak = min(max(h.MissedStreak, 0), maxMissedStreak)
	if h.SuspectUntil != nil {
		at := h.SuspectUntil.UTC()
		h.SuspectUntil = &at
	}
	suspect := h.SuspectUntil != nil && h.SuspectUntil.After(now)
	was := s.DispatchHealth != nil && s.DispatchHealth.SuspectUntil != nil && s.DispatchHealth.SuspectUntil.After(now)
	if suspect && !was {
		fmt.Fprintf(os.Stderr, "dispatch: the coordinator counted %d offers in a row that this node did not take; it sends no realtime jobs until %s\n", h.MissedStreak, h.SuspectUntil.Format(time.RFC3339))
	}
	s.DispatchHealth = &h
}

const statusFresh = coordinator.HeartbeatWaitSeconds*time.Second + coordinator.HeartbeatHoldJitter + coordinator.HeartbeatGrace + 15*time.Second

func localCommand(command string, output io.Writer) error {
	dir := os.Getenv("SCARLETT_STATE_DIR")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		dir = config.DefaultStateDir(home)
	}
	if !filepath.IsAbs(dir) {
		return errors.New("state directory must be absolute")
	}
	return localCommandDir(dir, command, output)
}

func localCommandDir(dir, command string, output io.Writer) error {
	if err := prepareStateDir(dir); err != nil {
		return err
	}
	if command == "diagnostics" {
		return json.NewEncoder(output).Encode(diagnostics.Read(dir))
	}
	switch command {
	case "drain":
		if err := writeLocalFile(dir, "drain", []byte("drained\n")); err != nil {
			return err
		}
	case "resume":
		if _, err := drainRequested(dir); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(dir, "drain")); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := syncDirectory(dir); err != nil {
			return err
		}
	case "relay-resume":

		if err := os.Remove(filepath.Join(dir, worker.RelayHaltFile)); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := syncDirectory(dir); err != nil {
			return err
		}
	}
	status := runtimeStatus{Version: coordinator.Version, State: "offline", Release: coordinator.NodeRelease, Services: []coordinator.ServiceHealth{}}
	raw, err := readLocalFile(filepath.Join(dir, "status.json"), maxStatusBytes)
	if err == nil && otherProtocol(raw) {

		raw, err = nil, os.ErrNotExist
	}
	if err == nil {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&status) != nil || decoder.Decode(new(any)) != io.EOF || status.Version != coordinator.Version || len(status.Services) > 3 || status.InFlight < 0 || status.InFlight > 128 || status.UnresolvedAttempts < 0 || status.UnresolvedAttempts > 1000000 || !validIdentityField(status.NodeID, 128) || (status.State != "running" && status.State != "draining" && status.State != "stopped") {
			return errors.New("invalid local status")
		}
		if !validHeartbeatStatus(status) {
			return errors.New("invalid local heartbeat status")
		}
		if !validAccountStatuses(status.Accounts) {
			return errors.New("invalid local account status")
		}
		if !validWebLimitStatus(status.WebLimit) {
			return errors.New("invalid local web limit status")
		}
		if (status.LatestRelease != "" && !coordinator.ValidVersion(status.LatestRelease)) || (status.UpdateAvailable || status.UpdateRequired) && status.LatestRelease == "" {
			return errors.New("invalid local release status")
		}

		status.Release = coordinator.NodeRelease
		status.UpdateAvailable = status.LatestRelease != "" && coordinator.CompareVersions(status.LatestRelease, coordinator.NodeRelease) > 0
		if c := status.JournalCapacity; c != nil && (c.Limits.Validate() != nil || c.Records < 0 || c.Records > c.Limits.MaxRecords || c.Bytes < 0 || c.Bytes > c.Limits.MaxTotalBytes || c.ReservedBytes < c.Bytes || c.TerminalRecords < 0 || c.TerminalBytes < 0 || c.AvailableRecords < 0 || c.AvailableRecords > c.Limits.MaxRecords-c.Records) {
			return errors.New("invalid journal capacity status")
		}
		if time.Since(status.UpdatedAt) > statusFresh || status.UpdatedAt.After(time.Now().Add(time.Second)) {
			status.State = "offline"
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	status.DrainRequested, err = drainRequested(dir)
	if err != nil {
		return err
	}
	if status.State == "running" || status.State == "draining" {
		loadReads(dir, &status)
	}
	return json.NewEncoder(output).Encode(status)
}

func otherProtocol(raw []byte) bool {
	var v struct {
		Version string `json:"version"`
	}
	return json.Unmarshal(raw, &v) == nil && v.Version != coordinator.Version && strings.HasPrefix(v.Version, "node-v")
}

func readLocalFile(name string, limit int64) ([]byte, error) {
	f, err := localfs.OpenPrivate(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > limit {
		return nil, errors.New("local state file must be regular, private and bounded")
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if len(raw) > int(limit) {
		return nil, errors.New("local state file too large")
	}
	return raw, err
}

func drainRequested(dir string) (bool, error) {
	raw, err := readLocalFile(filepath.Join(dir, "drain"), 8)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if string(raw) != "drained\n" {
		return false, errors.New("invalid drain request")
	}
	return true, nil
}

const maxStatusBytes = 64 << 10

func saveRuntimeStatus(dir string, status runtimeStatus) error {
	status.UpdatedAt = time.Now().UTC()
	saveReads(dir, &status)
	raw, err := json.Marshal(status)
	if err != nil {
		return err
	}
	return writeLocalFile(dir, "status.json", raw)
}

func writeLocalFile(dir, name string, raw []byte) error {
	return localfs.WriteAtomic(filepath.Join(dir, name), raw, true)
}
func syncDirectory(dir string) error { return localfs.SyncDir(dir) }

func waitForWorkers(workers *sync.WaitGroup, cancel func(), grace time.Duration) {
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		cancel()
		<-done
	}
}
