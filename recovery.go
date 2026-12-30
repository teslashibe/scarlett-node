package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/teslashibe/scarlett-node/internal/attempts"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/diagnostics"
)

func attemptRecord(l coordinator.Lease) (attempts.Record, error) {
	raw, err := json.Marshal(l)
	if err != nil {
		return attempts.Record{}, err
	}
	return attempts.Record{JobID: l.JobID, Attempt: l.Attempt, Fence: l.Fence, Fingerprint: attempts.Hash(raw), Deadline: l.LeaseDeadline}, nil
}

func recoverAttempt(ctx context.Context, client *coordinator.Client, journal *attempts.Journal, r attempts.Record) error {
	if r.State != "started" && r.State != "ready" {
		return errors.New("invalid pending attempt state")
	}
	status, err := client.AttemptStatus(ctx, r.JobID, r.Attempt, r.Fence)
	if err != nil {
		return err
	}
	switch status.State {
	case "accepted", "failed":

		if r.SubmissionSHA256 != "" && status.SubmissionSHA256 != "" && status.SubmissionSHA256 != r.SubmissionSHA256 {
			return errors.New("coordinator accepted a different attempt report")
		}
		return journal.Terminal(r)
	case "expired", "fenced":
		return journal.Terminal(r)
	case "proof_pending":
		return nil
	case "live":
		if r.State == "started" {
			body, err := json.Marshal(coordinator.Failure{Version: coordinator.Version, Attempt: r.Attempt, Fence: r.Fence, Code: "execution_uncertain"})
			if err != nil {
				return err
			}
			r, err = journal.Ready(r, "fail", body)
			if err != nil {
				return err
			}
		}
		return submitRecord(ctx, client, journal, r)
	}
	return errors.New("unknown reconciliation state")
}

func submitRecord(ctx context.Context, client *coordinator.Client, journal *attempts.Journal, r attempts.Record) error {
	path, err := coordinator.JobPath(r.JobID, r.Kind)
	if err != nil {
		return err
	}
	endReport := diagnostics.Start(ctx, "report_http", 0)
	status, err := client.Post(ctx, path, json.RawMessage(r.Body), nil)
	if err != nil {
		endReport(diagnosticOutcome(ctx, "", err))
		return err
	}
	if status == http.StatusAccepted && r.Kind == "proven" {
		endReport("success")
		return nil
	}
	if status != http.StatusOK && status != http.StatusCreated && status != http.StatusNoContent {
		endReport("report_error")
		return errors.New("unexpected attempt report status")
	}
	endReport("success")
	return journal.TerminalContext(ctx, r)
}

const reportRetryBudget = 10 * time.Second

var reportRetryBackoff = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}

func submitReport(ctx context.Context, client *coordinator.Client, journal *attempts.Journal, r attempts.Record, deadline time.Time) error {
	started := time.Now()
	for retry := 0; ; retry++ {
		err := submitRecord(ctx, client, journal, r)
		wait, again := reportRetryAfter(err, retry)
		if !again || ctx.Err() != nil || time.Since(started)+wait > reportRetryBudget || time.Now().Add(wait).After(deadline) {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
	}
}

func reportRetryAfter(err error, retry int) (time.Duration, bool) {
	var status *coordinator.StatusError
	switch {
	case err == nil:
		return 0, false
	case errors.As(err, &status):
		if status.Status != http.StatusTooManyRequests && (status.Status != http.StatusServiceUnavailable || status.Code != "network_unavailable") {
			return 0, false
		}
		if status.RetryAfter > 0 {
			return coordinator.RetryAfterWait(status.RetryAfter), true
		}
	case !errors.Is(err, coordinator.ErrUnavailable):
		return 0, false
	}
	if retry >= len(reportRetryBackoff) {
		return 0, false
	}
	step := reportRetryBackoff[retry]
	return step + rand.N(step/4+1), true
}

func rejectLease(ctx context.Context, client *coordinator.Client, journal *attempts.Journal, l coordinator.Lease, code string) error {
	if _, err := coordinator.JobPath(l.JobID, "fail"); err != nil {
		return err
	}
	r, err := attemptRecord(l)
	if err != nil {
		return err
	}

	r.NoProvider = true
	if err = journal.BeginContext(ctx, r); err != nil {
		return err
	}
	if l.AcceptanceRequired {
		if err = coordinator.ValidOffer(l, time.Now()); err != nil {

			if terminalErr := journal.TerminalContext(ctx, r); terminalErr != nil {
				return terminalErr
			}
			return err
		}
		endAccept := diagnostics.Start(ctx, "accept_http", 0)
		_, err = client.Accept(ctx, l)
		endAccept(diagnosticOutcome(ctx, "", err))
		if err != nil {
			return err
		}
	}
	raw, err := json.Marshal(coordinator.Failure{Version: coordinator.Version, Attempt: l.Attempt, Fence: l.Fence, Code: code})
	if err != nil {
		return err
	}
	r, err = journal.ReadyContext(ctx, r, "fail", raw)
	if err != nil {
		return err
	}
	return submitRecord(ctx, client, journal, r)
}

func declineOffer(ctx context.Context, client *coordinator.Client, l coordinator.Lease, reason string) {
	if client == nil || !l.AcceptanceRequired {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rejectTimeout)
	defer cancel()
	fmt.Fprintln(os.Stderr, "offer: rejected ("+reason+")")
	if err := client.Reject(ctx, l.OfferAttempt(), reason); err != nil {
		fmt.Fprintln(os.Stderr, "offer: rejection not delivered:", err)
	}
}

type activeAttempts struct {
	mu   sync.Mutex
	keys map[string]int
}

func (a *activeAttempts) add(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.keys == nil {
		a.keys = map[string]int{}
	}
	a.keys[key]++
}
func (a *activeAttempts) done(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.keys[key]--; a.keys[key] <= 0 {
		delete(a.keys, key)
	}
}
func (a *activeAttempts) snapshot() map[string]bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[string]bool, len(a.keys))
	for key := range a.keys {
		out[key] = true
	}
	return out
}

const (
	reconcileInterval = 30 * time.Second

	reconcileBacklogInterval = 5 * time.Second

	reconcilePassRecords = 8

	reconcilePassBudget = 2 * time.Second

	reconcileRecordTimeout = 5 * time.Second

	reconcileRetryWait    = 30 * time.Second
	reconcileRetryWaitCap = 5 * time.Minute
)

type idleReconciler struct {
	mu sync.Mutex

	next time.Time

	running bool

	waits map[string]reconcileWait
}

type reconcileWait struct {
	at   time.Time
	wait time.Duration
}

func (r *idleReconciler) due(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.running && !now.Before(r.next)
}

func (r *idleReconciler) busy() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running
}

func (r *idleReconciler) start(ctx context.Context, client *coordinator.Client, journal *attempts.Journal, active map[string]bool, running *sync.WaitGroup) error {
	due, err := r.choose(journal, active, time.Now())
	if err != nil || len(due) == 0 {
		return err
	}
	running.Add(1)
	go func() {
		defer running.Done()
		r.pass(ctx, client, journal, due)
	}()
	return nil
}

func (r *idleReconciler) reconcileIdle(ctx context.Context, client *coordinator.Client, journal *attempts.Journal, active map[string]bool) error {
	due, err := r.choose(journal, active, time.Now())
	if err != nil || len(due) == 0 {
		return err
	}
	r.pass(ctx, client, journal, due)
	return nil
}

func (r *idleReconciler) choose(journal *attempts.Journal, active map[string]bool, now time.Time) ([]attempts.Record, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.next = now.Add(reconcileInterval)
	records, err := journal.Pending()
	if err != nil {
		return nil, err
	}
	pending := make(map[string]bool, len(records))
	due := []attempts.Record{}
	for _, record := range records {
		key := record.Key()
		pending[key] = true
		if !active[key] && (record.State == "ready" || record.State == "started") && !now.Before(r.waits[key].at) {
			due = append(due, record)
		}
	}
	for key := range r.waits {
		if !pending[key] {
			delete(r.waits, key)
		}
	}
	sort.SliceStable(due, func(i, j int) bool {
		if past := !due[i].Deadline.After(now); past != !due[j].Deadline.After(now) {
			return !past
		}
		return due[i].Deadline.Before(due[j].Deadline)
	})
	r.running = len(due) > 0
	return due, nil
}

func (r *idleReconciler) pass(ctx context.Context, client *coordinator.Client, journal *attempts.Journal, due []attempts.Record) {
	started := time.Now()
	defer func() {
		r.mu.Lock()
		r.running = false
		r.mu.Unlock()
	}()
	for i, record := range due {
		if i == reconcilePassRecords || time.Since(started) >= reconcilePassBudget {
			r.mu.Lock()
			r.next = time.Now().Add(reconcileBacklogInterval)
			r.mu.Unlock()
			return
		}
		recordCtx, cancel := context.WithTimeout(ctx, reconcileRecordTimeout)
		err := recoverAttempt(recordCtx, client, journal, record)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "reconcile:", err)
		}
		r.mu.Lock()

		var status *coordinator.StatusError
		if !errors.As(err, &status) || status.Status != http.StatusTooManyRequests {
			r.wait(record.Key())
		}
		pause, stop := reconcileStop(err)
		if stop {
			r.next = time.Now().Add(max(reconcileInterval, pause))
		}
		r.mu.Unlock()
		if stop {
			return
		}
	}
}

func (r *idleReconciler) wait(key string) {
	if r.waits == nil {
		r.waits = map[string]reconcileWait{}
	}
	wait := reconcileRetryWait
	if last, ok := r.waits[key]; ok {
		wait = min(2*last.wait, reconcileRetryWaitCap)
	}
	r.waits[key] = reconcileWait{at: time.Now().Add(wait), wait: wait}
}

func reconcileStop(err error) (time.Duration, bool) {
	var status *coordinator.StatusError
	switch {
	case errors.As(err, &status):
		switch status.Status {
		case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return coordinator.RetryAfterWait(status.RetryAfter), true
		}
	case errors.Is(err, coordinator.ErrUnavailable):
		return 0, true
	}
	return 0, false
}
