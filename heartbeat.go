package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/update"
)

const heartbeatWatchInterval = time.Second

const heartbeatStatusRefresh = 10 * time.Second

const availabilityTimeout = 5 * time.Second

const goodbyePostWait = 200 * time.Millisecond

const rejectTimeout = 5 * time.Second

var sleepPauseLimit = 60 * time.Second

var (
	errHeartbeatStale = errors.New("heartbeat availability changed and could not be posted")

	errPollDrained = errors.New("heartbeat ended by a drain")

	errPollStopping = errors.New("heartbeat ended by a stop")

	errPollSleep = errors.New("heartbeat ended for sleep")

	errPollWake = errors.New("heartbeat ended on wake")
)

var errOwnerClosed = errors.New("owner pipe closed")

var notifyStop = func(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, syscall.SIGTERM, os.Interrupt)
}

type availability struct {
	drained, drainUnreadable, resting, journalFull bool
	services                                       string
}

func serviceStates(health []coordinator.ServiceHealth) string {

	snapshot, _ := json.Marshal(health)
	return string(snapshot)
}

type ownerCommand int

const (
	ownerSleep ownerCommand = iota + 1
	ownerWake
)

const maxOwnerLine = 64

func readOwner(owner io.Reader, commands chan<- ownerCommand, done <-chan struct{}, closed func()) {
	defer closed()
	reader := bufio.NewReaderSize(owner, 256)
	for {
		line, err := readOwnerLine(reader)
		if err != nil {
			return
		}
		var command ownerCommand
		switch line {
		case "sleep":
			command = ownerSleep
		case "wake":
			command = ownerWake
		default:
			continue
		}
		select {
		case commands <- command:
		case <-done:
			return
		}
	}
}

func readOwnerLine(r *bufio.Reader) (string, error) {
	var line []byte
	long := false
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > maxOwnerLine+2 {
			long = true
		} else {
			line = append(line, chunk...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return "", err
		}
		break
	}
	if long {
		return "", nil
	}
	return strings.TrimSpace(string(line)), nil
}

type clockReading struct {
	wall time.Time
	mono time.Duration
}

var processStart = time.Now()

var readClock = func() clockReading {
	now := time.Now()
	return clockReading{wall: now.Round(0), mono: now.Sub(processStart)}
}

const wallClockJump = 5 * time.Second

type clockWatch struct {
	mu   sync.Mutex
	last clockReading
	ok   bool
}

func (w *clockWatch) jumped() bool {
	now := readClock()
	w.mu.Lock()
	defer w.mu.Unlock()
	jumped := w.ok && now.wall.Sub(w.last.wall)-(now.mono-w.last.mono) > wallClockJump
	w.last, w.ok = now, true
	return jumped
}

type pollWatch struct {
	stop    context.Context
	sent    availability
	current func() availability

	changes <-chan struct{}
	owner   <-chan ownerCommand
	clock   *clockWatch

	post func(context.Context) (availability, error)

	goodbye     func(reason string, deadline time.Time)
	stopReason  func() string
	drainReason func() string
}

type watchResult struct {
	cause      error
	goodbye    bool
	wakeReason string
}

type postResult struct {
	sent availability
	err  error
}

func watchHeartbeat(ctx context.Context, cancel context.CancelCauseFunc, w pollWatch) watchResult {
	tick := time.NewTicker(heartbeatWatchInterval)
	defer tick.Stop()
	var ready <-chan time.Time
	if deadline := nextReady(w.sent); !deadline.IsZero() {
		timer := time.NewTimer(max(0, time.Until(deadline)))
		defer timer.Stop()
		ready = timer.C
	}
	due := time.NewTimer(time.Hour)
	due.Stop()
	defer due.Stop()
	advertised := w.sent
	var posting chan postResult
	var lastPost time.Time
	waiting := false
	end := func(cause error, reason string) watchResult {
		result := watchResult{cause: cause}
		if reason != "" {
			deadline := time.Now().Add(coordinator.GoodbyeTimeout)
			if posting != nil {

				select {
				case <-posting:
				case <-time.After(goodbyePostWait):
				}
			}
			w.goodbye(reason, deadline)
			result.goodbye = true
		}
		cancel(cause)
		return result
	}
	for {
		select {
		case <-ctx.Done():
			return watchResult{}
		case <-w.stop.Done():
			return end(errPollStopping, w.stopReason())
		case command := <-w.owner:
			if command == ownerSleep {
				return end(errPollSleep, coordinator.GoodbyeSleep)
			}
			result := end(errPollWake, "")
			result.wakeReason = "owner"
			return result
		case <-tick.C:
			if w.clock.jumped() {
				result := end(errPollWake, "")
				result.wakeReason = "clock_jump"
				return result
			}
		case <-w.changes:
		case <-ready:
			ready = nil
		case <-due.C:
			waiting = false
		case result := <-posting:
			posting = nil
			if result.err != nil {
				return end(errHeartbeatStale, "")
			}
			advertised = result.sent
		}
		if ctx.Err() != nil {
			return watchResult{}
		}
		a := w.current()
		if a.drainUnreadable || a.drained && !advertised.drained {
			return end(errPollDrained, w.drainReason())
		}
		if a == advertised || posting != nil || waiting {
			continue
		}
		if wait := coordinator.AvailabilityInterval - time.Since(lastPost); !lastPost.IsZero() && wait > 0 {
			due.Reset(wait)
			waiting = true
			continue
		}
		lastPost = time.Now()
		posting = make(chan postResult, 1)
		go func(out chan<- postResult) {
			postCtx, cancelPost := context.WithTimeout(context.Background(), availabilityTimeout)
			defer cancelPost()
			sent, err := w.post(postCtx)
			out <- postResult{sent, err}
		}(posting)
	}
}

func nextReady(sent availability) time.Time {
	var health []coordinator.ServiceHealth
	_ = json.Unmarshal([]byte(sent.services), &health)
	var deadline time.Time
	for _, service := range health {
		candidates := []*time.Time{service.NextReadyAt}
		for _, operation := range service.OperationAvailability {
			candidates = append(candidates, operation.NextReadyAt)
		}
		for _, at := range candidates {
			if at != nil && at.After(time.Now()) && (deadline.IsZero() || at.Before(deadline)) {
				deadline = *at
			}
		}
	}
	return deadline
}

type waitOutcome int

const (
	waitElapsed waitOutcome = iota
	waitStopped
	waitWake
	waitSleep
)

func waitFor(ctx context.Context, d time.Duration, commands <-chan ownerCommand, clock *clockWatch, refresh func()) (waitOutcome, string) {
	if ctx.Err() != nil {
		return waitStopped, ""
	}
	refresh()
	timer := time.NewTimer(d)
	defer timer.Stop()
	save := time.NewTicker(heartbeatStatusRefresh)
	defer save.Stop()
	tick := time.NewTicker(heartbeatWatchInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return waitStopped, ""
		case <-timer.C:
			return waitElapsed, ""
		case <-save.C:
			refresh()
		case <-tick.C:
			if clock.jumped() {
				return waitWake, "clock_jump"
			}
		case command := <-commands:
			if command == ownerWake {
				return waitWake, "owner"
			}
			return waitSleep, ""
		}
	}
}

func drainGoodbyeReason(stateDir string) string {
	s, err := update.StateFile{Path: filepath.Join(stateDir, "update-state.json")}.Read()
	if err == nil && s.Pending != nil && (s.Pending.Phase == update.PhaseDraining || s.Pending.Phase == update.PhaseHandoff) {
		return coordinator.GoodbyeUpdate
	}
	return coordinator.GoodbyeStop
}

type heartbeatCounters struct {
	polls, failures, sleeps, wakes atomic.Int64
	lastPoll                       atomic.Int64
	mu                             sync.Mutex
	lastWakeAt                     time.Time
	lastWake                       string
}

func (h *heartbeatCounters) wake(reason string) {
	h.wakes.Add(1)
	h.mu.Lock()
	h.lastWakeAt, h.lastWake = time.Now().UTC(), reason
	h.mu.Unlock()
}

func (h *heartbeatCounters) snapshot(stats coordinator.Stats) *heartbeatDiagnostics {
	d := &heartbeatDiagnostics{Polls: h.polls.Load(), Failures: h.failures.Load(), LastPollMS: time.Duration(h.lastPoll.Load()).Milliseconds(),
		RTTMS: stats.RTT.Milliseconds(), Reconnects: max(0, stats.Connections-1), AvailabilityPosts: stats.AvailabilityPosts,
		Goodbyes: stats.Goodbyes, RejectedOffers: stats.Rejections, Sleeps: h.sleeps.Load(), Wakes: h.wakes.Load()}
	h.mu.Lock()
	if !h.lastWakeAt.IsZero() {
		at := h.lastWakeAt
		d.LastWakeAt, d.LastWake = &at, h.lastWake
	}
	h.mu.Unlock()
	return d
}
