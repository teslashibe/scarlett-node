package webruntime

import (
	"encoding/json"
	"io"
	"path/filepath"
	"slices"
	"time"

	"github.com/teslashibe/scarlett-node/internal/localfs"
)

var SolverProviders = []string{"capmonster", "capsolver", "2captcha"}

type Solvers struct {
	Keys map[string]string

	MaxSolvesPerFetch int

	MaxMicroUSDPerDay int64

	Experimental bool
}

func (Solvers) String() string   { return "web solvers [redacted]" }
func (Solvers) GoString() string { return "webruntime.Solvers{}" }

func (s *Solvers) Providers() []string {
	if s == nil {
		return nil
	}
	var out []string
	for _, name := range SolverProviders {
		if s.Keys[name] != "" {
			out = append(out, name)
		}
	}
	return out
}

func (s *Solvers) valid() bool {
	if s == nil || len(s.Providers()) == 0 || len(s.Providers()) != len(s.Keys) || s.MaxSolvesPerFetch < 1 || s.MaxSolvesPerFetch > 4 || s.MaxMicroUSDPerDay < 1 {
		return false
	}
	return true
}

func (s *Solvers) helperConfig() string {
	config := map[string]any{"max_solves_per_fetch": s.MaxSolvesPerFetch, "experimental": s.Experimental}
	for _, name := range s.Providers() {
		config[name] = s.Keys[name]
	}
	raw, _ := json.Marshal(config)
	return string(raw)
}

const maxFetchMicroUSD = 20_000_000

const spendFile = "solver-spend.json"

type spendRecord struct {
	Day      string `json:"day"`
	MicroUSD int64  `json:"micro_usd"`
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

func (m *Manager) spentLocked() int64 {
	today := day(m.d.now())
	if !m.spendLoaded {
		m.spendLoaded = true
		if f, err := localfs.OpenPrivate(filepath.Join(m.cfg.StateDir, "web-browser", spendFile)); err == nil {
			var r spendRecord
			if json.NewDecoder(io.LimitReader(f, 4096)).Decode(&r) == nil && r.MicroUSD >= 0 {
				m.spend = r
			}
			f.Close()
		}
	}
	if m.spend.Day != today {
		m.spend = spendRecord{Day: today}
	}
	return m.spend.MicroUSD
}

func (m *Manager) solverAllowedLocked() bool {
	s := m.cfg.Solvers
	return s.valid() && m.spentLocked() < s.MaxMicroUSDPerDay
}

func (m *Manager) recordSpend(micro int64) {
	if micro <= 0 {
		return
	}
	m.mu.Lock()
	m.spentLocked()
	m.spend.MicroUSD += micro
	record := m.spend
	reached := m.cfg.Solvers.valid() && record.MicroUSD >= m.cfg.Solvers.MaxMicroUSDPerDay
	m.mu.Unlock()
	if raw, err := json.Marshal(record); err == nil {
		dir := filepath.Join(m.cfg.StateDir, "web-browser")
		if privateDir(dir) == nil {
			_ = localfs.WriteAtomic(filepath.Join(dir, spendFile), append(raw, '\n'), true)
		}
	}
	if reached {
		m.cfg.Logf("web browser: solver daily cap reached")
	}
}

func (m *Manager) solversMatch(built []string) bool {
	want := slices.Clone(m.cfg.Solvers.Providers())
	got := slices.Clone(built)
	slices.Sort(want)
	slices.Sort(got)
	return slices.Equal(want, got)
}

func (m *Manager) solverEnv() []string {
	if !m.cfg.Solvers.valid() {
		return nil
	}
	return []string{"WEB_SOLVER_CONFIG=" + m.cfg.Solvers.helperConfig()}
}
