package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/teslashibe/scarlett-node/internal/localfs"
)

const (
	defaultXChromeUA   = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	maxXWarmupBytes    = 32768
	maxXWarmupAccounts = 64
)

type xWarmupFile struct {
	Version  int                      `json:"version"`
	Accounts map[string]xWarmupRecord `json:"accounts"`
}

type xWarmupRecord struct {
	FirstVerifiedAt time.Time `json:"first_verified_at"`
	Aged            bool      `json:"aged,omitempty"`
	WindowHour      int64     `json:"window_hour,omitempty"`
	HourReads       int       `json:"hour_reads,omitempty"`
	HourSearches    int       `json:"hour_searches,omitempty"`
	WindowDay       int64     `json:"window_day,omitempty"`
	DayReads        int       `json:"day_reads,omitempty"`
	SearchMisses    int       `json:"search_misses,omitempty"`
	SearchRestUntil time.Time `json:"search_rest_until,omitempty"`
	DemotedUntil    time.Time `json:"demoted_until,omitempty"`
}

func xWarmupPath(dir string) string { return filepath.Join(dir, "x-warmup.json") }

func lockXWarmup(dir string) (*os.File, error) {
	if localfs.CheckOwnedDir(dir) != nil {
		return nil, errors.New("X warm-up directory must be private and owned")
	}
	return localfs.LockPrivateWait(filepath.Join(dir, ".x-warmup.lock"))
}

func validXWarmupRecord(rec xWarmupRecord) bool {
	return !rec.FirstVerifiedAt.IsZero() &&
		rec.WindowHour >= 0 && rec.HourReads >= 0 && rec.HourSearches >= 0 &&
		rec.WindowDay >= 0 && rec.DayReads >= 0 && rec.SearchMisses >= 0
}

func validXWarmupFile(f xWarmupFile) bool {
	if f.Version != 1 || f.Accounts == nil || len(f.Accounts) > maxXWarmupAccounts {
		return false
	}
	for id, rec := range f.Accounts {
		if !validCooldownIdentity(id) || !validXWarmupRecord(rec) {
			return false
		}
	}
	return true
}

func loadXWarmupFile(dir string) (xWarmupFile, error) {
	f := xWarmupFile{Version: 1, Accounts: map[string]xWarmupRecord{}}
	raw, err := readLocalFile(xWarmupPath(dir), maxXWarmupBytes)
	if os.IsNotExist(err) {
		return f, nil
	}
	if err != nil {
		return f, errors.New("cannot read private X warm-up state")
	}
	if !uniqueIdentityJSON(raw) {
		return f, errors.New("invalid private X warm-up state")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&f) != nil || d.Decode(new(any)) != io.EOF || !validXWarmupFile(f) {
		return f, errors.New("invalid private X warm-up state")
	}
	return f, nil
}

func writeXWarmupFile(dir string, f xWarmupFile) error {
	if !validXWarmupFile(f) {
		return errors.New("invalid private X warm-up state")
	}
	raw, err := json.Marshal(f)
	if err != nil || len(raw) > maxXWarmupBytes {
		return errors.New("private X warm-up limit exceeded")
	}
	return writeLocalFile(dir, filepath.Base(xWarmupPath(dir)), raw)
}

func enrollXAccountWarmup(dir, identityID string, now time.Time, aged bool) error {
	if dir == "" || identityID == "" {
		return nil
	}
	if !validCooldownIdentity(identityID) {
		return errors.New("invalid X identity")
	}
	lock, err := lockXWarmup(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	f, err := loadXWarmupFile(dir)
	if err != nil {
		return err
	}
	if rec, exists := f.Accounts[identityID]; exists {
		if !aged || rec.Aged {
			return nil
		}
		rec.Aged = true
		f.Accounts[identityID] = rec
		return writeXWarmupFile(dir, f)
	}
	if len(f.Accounts) >= maxXWarmupAccounts {
		return errors.New("private X warm-up limit exceeded")
	}
	f.Accounts[identityID] = xWarmupRecord{FirstVerifiedAt: now.UTC(), Aged: aged}
	return writeXWarmupFile(dir, f)
}

func xWarmupFileStamp(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%d:%d", info.ModTime().UnixNano(), info.Size(), info.Mode().Perm())
}

func (p *servicePool) loadXWarmup(now time.Time) {
	if p.config.StateDir == "" {
		if p.xWarmup == nil {
			p.xWarmup = map[string]xWarmupRecord{}
		}
		return
	}
	stamp := xWarmupFileStamp(xWarmupPath(p.config.StateDir))
	if p.xWarmup != nil && stamp == p.xWarmupStamp {
		return
	}
	f, err := loadXWarmupFile(p.config.StateDir)
	if err != nil {
		p.xIdentityHealthError = true
		return
	}
	p.xWarmup = f.Accounts
	p.xWarmupStamp = stamp
}

func (p *servicePool) saveXWarmupLocked() {
	if p.config.StateDir == "" {
		return
	}
	lock, err := lockXWarmup(p.config.StateDir)
	if err != nil {
		p.xIdentityHealthError = true
		return
	}
	defer lock.Close()
	if writeXWarmupFile(p.config.StateDir, xWarmupFile{Version: 1, Accounts: p.xWarmup}) != nil {
		p.xIdentityHealthError = true
		return
	}
	p.xWarmupStamp = xWarmupFileStamp(xWarmupPath(p.config.StateDir))
}

func xWarmupStageFor(rec xWarmupRecord, now time.Time) (stage string, day int) {
	age := now.Sub(rec.FirstVerifiedAt)
	if age < 0 {
		age = 0
	}
	day = int(age/(24*time.Hour)) + 1
	switch {
	case !rec.Aged && age < 4*time.Hour:
		return "cooloff", day
	case !rec.Aged && (age < 72*time.Hour || now.Before(rec.DemotedUntil)):
		return "light_reads", day
	case !rec.Aged && age < 7*24*time.Hour:
		return "graduated_search", day
	default:
		return "seasoned", day
	}
}

func (p *servicePool) xWarmupReadyAt(id, operation string, now time.Time) time.Time {
	if id == "" || p.xWarmup == nil {
		return time.Time{}
	}
	rec, ok := p.xWarmup[id]
	if !ok {
		return time.Time{}
	}
	stage, _ := xWarmupStageFor(rec, now)
	curHour := now.UTC().Unix() / 3600
	curDay := now.UTC().Unix() / 86400
	nextHour := time.Unix((curHour+1)*3600, 0).UTC()
	nextDay := time.Unix((curDay+1)*86400, 0).UTC()
	hourReads, hourSearches, dayReads := 0, 0, 0
	if rec.WindowHour == curHour {
		hourReads, hourSearches = rec.HourReads, rec.HourSearches
	}
	if rec.WindowDay == curDay {
		dayReads = rec.DayReads
	}
	var at time.Time
	raise := func(t time.Time) {
		if t.After(at) {
			at = t
		}
	}
	switch stage {
	case "cooloff":
		raise(rec.FirstVerifiedAt.Add(4 * time.Hour))
	case "light_reads":
		if operation == "search" || operation == "" {
			raise(rec.FirstVerifiedAt.Add(72 * time.Hour))
			raise(rec.DemotedUntil)
		}
		if hourReads >= 4 {
			raise(nextHour)
		}
		if dayReads >= 20 {
			raise(nextDay)
		}
	case "graduated_search":
		if (operation == "search" || operation == "") && hourSearches >= 3 {
			raise(nextHour)
		}
		if hourReads >= 10 {
			raise(nextHour)
		}
		if dayReads >= 60 {
			raise(nextDay)
		}
	case "seasoned":
		if hourReads >= 30 {
			raise(nextHour)
		}
		if dayReads >= 240 {
			raise(nextDay)
		}
	}
	if (operation == "search" || operation == "") && rec.SearchRestUntil.After(at) {
		at = rec.SearchRestUntil
	}
	return at
}

func (p *servicePool) xWarmupStageGap(id string, now time.Time) time.Duration {
	if id == "" || p.xWarmup == nil {
		return 2500 * time.Millisecond
	}
	rec, ok := p.xWarmup[id]
	if !ok {
		return 2500 * time.Millisecond
	}
	stage, _ := xWarmupStageFor(rec, now)
	switch stage {
	case "cooloff", "light_reads":
		return 8 * time.Second
	case "graduated_search":
		return 4 * time.Second
	default:
		return 2500 * time.Millisecond
	}
}

func (p *servicePool) xWarmupTelemetry(id string, now time.Time) (stage string, day, dayReads, dayLimit int) {
	if id == "" || p.xWarmup == nil {
		return "", 0, 0, 0
	}
	rec, ok := p.xWarmup[id]
	if !ok {
		return "", 0, 0, 0
	}
	stage, day = xWarmupStageFor(rec, now)
	curDay := now.UTC().Unix() / 86400
	if rec.WindowDay == curDay {
		dayReads = rec.DayReads
	}
	switch stage {
	case "cooloff":
		dayLimit = 0
	case "light_reads":
		dayLimit = 20
	case "graduated_search":
		dayLimit = 60
	default:
		dayLimit = 240
	}
	return stage, day, dayReads, dayLimit
}

func (p *servicePool) observeXOutcome(identityID, operation, verdict string, pages int) {
	p.observeXOutcomeAt(identityID, operation, verdict, pages, time.Now().UTC())
}

func (p *servicePool) observeXOutcomeAt(identityID, operation, verdict string, pages int, now time.Time) {
	if identityID == "" || !validCooldownIdentity(identityID) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.notifyAvailability()
	p.loadXWarmup(now)
	if p.xIdentityHealthError {
		return
	}
	rec, enrolled := p.xWarmup[identityID]
	stage := "seasoned"
	if enrolled {
		stage, _ = xWarmupStageFor(rec, now)
	}
	if !enrolled && verdict != "search_gate_suspended" {
		return
	}
	if enrolled {
		curHour := now.UTC().Unix() / 3600
		curDay := now.UTC().Unix() / 86400
		if rec.WindowHour != curHour {
			rec.WindowHour = curHour
			rec.HourReads = 0
			rec.HourSearches = 0
		}
		if rec.WindowDay != curDay {
			rec.WindowDay = curDay
			rec.DayReads = 0
		}
		n := pages
		if n < 1 {
			n = 1
		}
		rec.HourReads += n
		rec.DayReads += n
		if operation == "search" {
			rec.HourSearches++
		}
		if operation == "search" && verdict == "served" {
			rec.SearchMisses = 0
		}
	}
	switch verdict {
	case "search_gate_suspended":
		if stage == "cooloff" || stage == "light_reads" || stage == "graduated_search" {
			until := now.Add(48 * time.Hour)
			if until.After(rec.SearchRestUntil) {
				rec.SearchRestUntil = until
			}
			if until.After(rec.DemotedUntil) {
				rec.DemotedUntil = until
			}
		} else {
			if !enrolled {
				if len(p.xWarmup) >= maxXWarmupAccounts {
					p.xIdentityHealthError = true
					return
				}
				rec = xWarmupRecord{FirstVerifiedAt: now.UTC(), Aged: true}
			}
			until := now.Add(24 * time.Hour)
			if until.After(rec.SearchRestUntil) {
				rec.SearchRestUntil = until
			}
		}
	case "search_404":
		if enrolled {
			rec.SearchMisses++
			if stage == "graduated_search" && rec.SearchMisses >= 2 {
				until := now.Add(48 * time.Hour)
				if until.After(rec.SearchRestUntil) {
					rec.SearchRestUntil = until
				}
				if until.After(rec.DemotedUntil) {
					rec.DemotedUntil = until
				}
			}
		}
	case "rate_limited":
		if stage == "light_reads" {
			p.recordXCooldown(identityID, now.Add(24*time.Hour), false)
		}
	case "suspended_64", "locked_326":
		if stage == "light_reads" || stage == "graduated_search" {
			p.recordXCooldown(identityID, now.Add(24*time.Hour), false)
		}
	}
	p.xWarmup[identityID] = rec
	p.saveXWarmupLocked()
}
