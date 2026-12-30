package worker

import (
	"math"
	"slices"
	"sync"
	"time"

	"github.com/teslashibe/scarlett-node/internal/config"
)

const (
	webLimitWindow = 20

	webLimitBaseline    = 5 * time.Minute
	webLimitBaselineCap = 4096

	webLimitGrowLatency = 1.25
	webLimitCutLatency  = 2.0

	webLimitGrowCPU = 0.70

	webLimitEvents    = 3
	webLimitEventSpan = 60 * time.Second

	webLimitPressureHold = 5 * time.Second

	webLimitSampleEvery = time.Second

	webTimeoutWall = 20 * time.Second
)

const (
	WebLimitStart = "start"

	WebLimitHealthy = "healthy"

	WebLimitTimeouts = "timeouts"

	WebLimitVerifierBusy = "verifier_busy"

	WebLimitLatency = "latency"

	WebLimitMemoryPressure = "memory_pressure"
)

func ValidWebLimitReason(reason string) bool {
	switch reason {
	case WebLimitStart, WebLimitHealthy, WebLimitTimeouts, WebLimitVerifierBusy, WebLimitLatency, WebLimitMemoryPressure:
		return true
	}
	return false
}

type MemoryLevel int

const (
	MemoryNormal MemoryLevel = iota

	MemoryWarn

	MemoryCritical
)

type HostLoad struct {
	CPU      float64
	CPUKnown bool
	Memory   MemoryLevel
}

type HostSampler interface {
	Sample(now time.Time) HostLoad
}

type WebLimitChange struct {
	From, To int
	Reason   string
	At       time.Time
}

type WebLimitStatus struct {
	Limit     int
	Reason    string
	ChangedAt time.Time
}

type WebLimitOptions struct {
	Min, Start, Max int
	Host            HostSampler
	Now             func() time.Time
	OnChange        func(WebLimitChange)
}

type WebLimiter struct {
	mu       sync.Mutex
	min, max int
	host     HostSampler
	now      func() time.Time
	onChange func(WebLimitChange)

	limit     int
	reason    string
	changedAt time.Time

	gen, cutGen uint64
	cutAt       time.Time

	streak int
	window []time.Duration

	baseline  []webLimitSample
	events    []time.Time
	load      HostLoad
	sampledAt time.Time
}

type webLimitSample struct {
	at   time.Time
	wall time.Duration
}

func NewWebLimiter(o WebLimitOptions) *WebLimiter {
	l := &WebLimiter{min: max(o.Min, 1), host: o.Host, now: o.Now, onChange: o.OnChange, reason: WebLimitStart}
	l.max = max(o.Max, l.min)
	l.limit = min(max(o.Start, l.min), l.max)
	if l.now == nil {
		l.now = time.Now
	}
	if l.host == nil {
		l.host = NewHostSampler()
	}
	return l
}

func (l *WebLimiter) Limit() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.limit
}

func (l *WebLimiter) Status() WebLimitStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	return WebLimitStatus{Limit: l.limit, Reason: l.reason, ChangedAt: l.changedAt}
}

func (l *WebLimiter) Admit(inFlight int) *WebPage {
	l.mu.Lock()
	defer l.mu.Unlock()
	return &WebPage{l: l, gen: l.gen, utilized: 2*inFlight >= l.limit}
}

func (l *WebLimiter) Tick() {
	l.mu.Lock()
	change := l.pressureLocked(l.now())
	l.mu.Unlock()
	l.notify(change)
}

func (l *WebLimiter) notify(change *WebLimitChange) {
	if change != nil && l.onChange != nil {
		l.onChange(*change)
	}
}

type WebPage struct {
	l        *WebLimiter
	gen      uint64
	utilized bool

	wall    time.Duration
	hops    int
	flagged bool
	done    bool
}

var _ config.WebObserver = (*WebPage)(nil)

func (p *WebPage) Hop(code string, wall time.Duration, timedOut bool) {
	l := p.l
	l.mu.Lock()
	var change *WebLimitChange
	switch {
	case p.done:
	case code == "":
		p.wall += max(wall, 0)
		p.hops++
	case code == "verifier_busy":
		change = l.flagLocked(p, WebLimitVerifierBusy, l.now())
	case timedOut:
		change = l.flagLocked(p, WebLimitTimeouts, l.now())
	}
	l.mu.Unlock()
	l.notify(change)
}

func (p *WebPage) Done(code string, timedOut bool) {
	l := p.l
	l.mu.Lock()
	var change *WebLimitChange
	if !p.done {
		p.done = true
		now := l.now()
		if timedOut {
			change = l.flagLocked(p, WebLimitTimeouts, now)
		}
		if change == nil {
			change = l.finishLocked(p, code, now)
		}
		if change == nil {
			change = l.pressureLocked(now)
		}
	}
	l.mu.Unlock()
	l.notify(change)
}

func (l *WebLimiter) flagLocked(p *WebPage, reason string, now time.Time) *WebLimitChange {
	l.streak = 0
	counted := !p.flagged && p.gen >= l.cutGen
	p.flagged = true
	if !counted {
		return nil
	}
	kept := l.events[:0]
	for _, at := range l.events {
		if now.Sub(at) < webLimitEventSpan {
			kept = append(kept, at)
		}
	}
	l.events = append(kept, now)
	if len(l.events) < webLimitEvents {
		return nil
	}
	return l.cutLocked(reason, now)
}

func (l *WebLimiter) finishLocked(p *WebPage, code string, now time.Time) *WebLimitChange {
	if code != "" || p.hops == 0 {
		return nil
	}
	wall := p.wall / time.Duration(p.hops)
	l.baseline = append(l.baseline, webLimitSample{now, wall})
	l.pruneLocked(now)
	if p.flagged || !p.utilized || p.gen != l.gen {
		return nil
	}
	l.window = append(l.window, wall)
	if len(l.window) > webLimitWindow {
		l.window = slices.Delete(l.window, 0, len(l.window)-webLimitWindow)
	}
	l.streak++
	if len(l.window) < webLimitWindow {
		return nil
	}
	base, ok := l.baselineLocked(now)
	if !ok {
		return nil
	}
	p90 := float64(percentile(slices.Clone(l.window), 0.9))
	if p90 > webLimitCutLatency*float64(base) {
		return l.cutLocked(WebLimitLatency, now)
	}
	if l.streak < webLimitWindow || l.limit >= l.max || p90 > webLimitGrowLatency*float64(base) {
		return nil
	}
	if load := l.sampleLocked(now); load.Memory != MemoryNormal || load.CPUKnown && load.CPU >= webLimitGrowCPU {
		return nil
	}
	return l.setLocked(l.limit+1, WebLimitHealthy, now)
}

func (l *WebLimiter) pruneLocked(now time.Time) {
	drop := 0
	for drop < len(l.baseline) && now.Sub(l.baseline[drop].at) > webLimitBaseline {
		drop++
	}
	if drop = max(drop, len(l.baseline)-webLimitBaselineCap); drop > 0 {
		l.baseline = slices.Delete(l.baseline, 0, drop)
	}
}

func (l *WebLimiter) baselineLocked(now time.Time) (time.Duration, bool) {
	l.pruneLocked(now)
	if len(l.baseline) < webLimitWindow {
		return 0, false
	}
	walls := make([]time.Duration, len(l.baseline))
	for i, s := range l.baseline {
		walls[i] = s.wall
	}
	return percentile(walls, 0.5), true
}

func (l *WebLimiter) pressureLocked(now time.Time) *WebLimitChange {
	if l.sampleLocked(now).Memory != MemoryCritical || !l.cutAt.IsZero() && now.Sub(l.cutAt) < webLimitPressureHold {
		return nil
	}
	return l.cutLocked(WebLimitMemoryPressure, now)
}

func (l *WebLimiter) sampleLocked(now time.Time) HostLoad {
	if l.sampledAt.IsZero() || now.Sub(l.sampledAt) >= webLimitSampleEvery || now.Before(l.sampledAt) {
		l.load, l.sampledAt = l.host.Sample(now), now
	}
	return l.load
}

func (l *WebLimiter) cutLocked(reason string, now time.Time) *WebLimitChange {
	l.events = l.events[:0]
	l.cutAt = now
	to := max(l.min, l.limit/2)
	if to == l.limit {
		return nil
	}
	change := l.setLocked(to, reason, now)
	l.cutGen = l.gen
	return change
}

func (l *WebLimiter) setLocked(to int, reason string, now time.Time) *WebLimitChange {
	change := &WebLimitChange{From: l.limit, To: to, Reason: reason, At: now}
	l.limit, l.reason, l.changedAt = to, reason, now
	l.gen++
	l.streak = 0
	l.window = l.window[:0]
	return change
}

func percentile(values []time.Duration, q float64) time.Duration {
	slices.Sort(values)
	i := int(math.Ceil(q*float64(len(values)))) - 1
	return values[min(max(i, 0), len(values)-1)]
}
