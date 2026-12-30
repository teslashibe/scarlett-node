package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/teslashibe/scarlett-node/internal/attempts"
	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/coordinator"
	"github.com/teslashibe/scarlett-node/internal/diagnostics"
	"github.com/teslashibe/scarlett-node/internal/localfs"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

type identity struct {
	NodeID         string `json:"node_id"`
	SupplierPubkey string `json:"supplier_pubkey"`
	Credential     string `json:"credential"`
}

func main() {
	if err := start(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func start(args []string) error {
	if len(args) > 0 && args[0] == "desktop" {
		return desktopCommand(args[1:], os.Stdin, os.Stdout)
	}
	if len(args) > 0 && args[0] == "accounts" {
		return accountsCommand(args[1:], os.Stdin, os.Stdout)
	}
	if len(args) > 0 && args[0] == "web-runtime" {
		return webRuntimeCommand(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "update" {
		return updateCommand(args[1:], os.Stdin, os.Stdout)
	}
	if len(args) != 1 {
		return errors.New("usage: scarlett-node pair|run|status|diagnostics|drain|resume|relay-resume|accounts|web-runtime|update")
	}
	if args[0] == "status" || args[0] == "diagnostics" || args[0] == "drain" || args[0] == "resume" || args[0] == "relay-resume" {
		return localCommand(args[0], os.Stdout)
	}
	if args[0] != "pair" && args[0] != "run" {
		return errors.New("usage: scarlett-node pair|run|status|diagnostics|drain|resume|relay-resume|accounts|web-runtime|update")
	}
	c, err := config.Load()
	if err != nil {
		return err
	}
	if args[0] == "pair" {
		return pair(c)
	}
	return run(c)
}
func identityPath(c config.Config) string { return filepath.Join(c.StateDir, "identity.json") }
func pair(c config.Config) error {
	if err := prepareStateDir(c.StateDir); err != nil {
		return err
	}
	if _, err := os.Lstat(identityPath(c)); err == nil {
		return errors.New("already paired; refusing to overwrite credentials")
	} else if !os.IsNotExist(err) {
		return err
	}
	fmt.Fprintln(os.Stderr, "Enter one-time pairing code:")
	code, err := readProtectedPairCode(os.Stdin)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return err
	}
	client, err := coordinator.NewWithCA(c.Coordinator, "", c.CoordinatorCA)
	if err != nil {
		return err
	}
	var reply coordinator.PairReply
	_, err = client.Post(context.Background(), "/api/node/v1/pair", map[string]string{"version": coordinator.Version, "code": code, "profile": c.Profile}, &reply)
	if err != nil {
		return err
	}
	if reply.Version != coordinator.Version || !validIdentityField(reply.NodeID, 128) || !validIdentityField(reply.SupplierPubkey, 128) || !validIdentityField(reply.Credential, 4096) {
		return errors.New("invalid pairing response")
	}
	if err = saveIdentity(c, identity{reply.NodeID, reply.SupplierPubkey, reply.Credential}); err != nil {
		return err
	}
	fmt.Printf("Paired node %s (supplier %s)\n", reply.NodeID, reply.SupplierPubkey)
	return nil
}
func loadIdentity(c config.Config) (identity, error) {
	var id identity
	if err := localfs.CheckDir(c.StateDir); err != nil {
		return id, err
	}
	f, err := localfs.OpenPrivate(identityPath(c))
	if err != nil {
		return id, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil {
		return id, err
	}
	if len(data) > 8192 {
		return id, errors.New("identity too large")
	}
	if err = json.Unmarshal(data, &id); err != nil {
		return id, err
	}
	if id.Credential == "" || id.NodeID == "" {
		return id, errors.New("incomplete identity")
	}
	return id, nil
}

const capacityRest = 30 * time.Second

func restsNode(pooled bool, code string) bool {
	return code == "capacity_unavailable" && !pooled
}

var webWorker = func(c config.Config) worker.Web { return worker.Web{Config: c} }

var nodeBrowser atomic.Value

type browserHolder struct{ tier worker.BrowserTier }

func setNodeBrowser(tier worker.BrowserTier) { nodeBrowser.Store(browserHolder{tier}) }

func currentBrowser() worker.BrowserTier {
	held, _ := nodeBrowser.Load().(browserHolder)
	return held.tier
}

const (
	heartbeatBackoffBase = time.Second
	heartbeatBackoffCap  = 15 * time.Second
)

type heartbeatBackoff struct {
	step time.Duration

	fixed time.Duration

	jitter func(n time.Duration) time.Duration
}

func (b *heartbeatBackoff) next(err error) time.Duration {
	wait := b.fixed
	if wait == 0 {
		b.step = min(max(2*b.step, heartbeatBackoffBase), heartbeatBackoffCap)
		half := max(b.step/2, heartbeatBackoffBase)
		spread := b.step - b.step/2
		if b.jitter != nil {
			wait = half + min(max(b.jitter(spread), 0), spread)
		} else {
			wait = half + rand.N(spread+1)
		}
	}
	var status *coordinator.StatusError
	if errors.As(err, &status) && (status.Status == http.StatusTooManyRequests || status.Status == http.StatusServiceUnavailable) && status.RetryAfter > 0 {
		wait = max(wait, coordinator.RetryAfterWait(status.RetryAfter))
	}
	return wait
}

func (b *heartbeatBackoff) reset() { b.step = 0 }

var newHeartbeatBackoff = func(localFixture bool) heartbeatBackoff {
	if localFixture {
		return heartbeatBackoff{fixed: time.Second}
	}
	return heartbeatBackoff{}
}

const xKeepInterval = 15 * time.Second

func keepXClientsWarm(ctx context.Context, c config.Config, clients *worker.XClients, pool *servicePool, every time.Duration) {
	clients.Warm(ctx, c, pool.xAccounts())
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			clients.Retain(pool.xSessionPaths())
			clients.Ensure(c, pool.xAccounts())
		}
	}
}

func startXKeeper(ctx context.Context, c config.Config, clients *worker.XClients, pool *servicePool, every time.Duration) (stop func()) {
	clients.RefreshAdmission(pool.xRefreshAllowed)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		keepXClientsWarm(ctx, c, clients, pool, every)
	}()
	return func() { cancel(); <-done }
}

func run(c config.Config) error {
	return runWithOwner(c, nil)
}
func runWithOwner(c config.Config, owner io.Reader) error {
	if err := prepareStateDir(c.StateDir); err != nil {
		return err
	}

	if err := worker.LoadRelayHalt(c.StateDir); err != nil {
		return err
	}
	journal, err := attempts.OpenWithLimits(filepath.Join(c.StateDir, "attempts"), c.JournalLimits)
	if err != nil {
		return err
	}
	defer journal.Close()
	cred, nodeID := c.Credential, c.NodeID
	if cred == "" {
		id, err := loadIdentity(c)
		if err != nil {
			return err
		}
		cred, nodeID = id.Credential, id.NodeID
	} else if nodeID == "" {
		return errors.New("SCARLETT_NODE_ID required with SCARLETT_CREDENTIAL")
	}
	client, err := coordinator.NewWithCA(c.Coordinator, cred, c.CoordinatorCA)
	if err != nil {
		return err
	}
	if c.LocalFixture {
		client.EchoUnqualifiedHTTP = true
	}

	failures := newHeartbeatBackoff(c.LocalFixture)
	drainRejectDelay := 5 * time.Second
	if c.LocalFixture {
		drainRejectDelay = time.Second
	}

	signals, stopSignals := notifyStop(context.Background())
	defer stopSignals()
	ctx, stopRun := context.WithCancelCause(signals)
	defer stopRun(nil)
	ownerDone := make(chan struct{})
	defer close(ownerDone)
	var commands chan ownerCommand
	if owner != nil {
		commands = make(chan ownerCommand, 4)
		go readOwner(owner, commands, ownerDone, func() { stopRun(errOwnerClosed) })
	}
	stopReason := func() string {
		if errors.Is(context.Cause(ctx), errOwnerClosed) {
			return coordinator.GoodbyeStop
		}
		return coordinator.GoodbyeSignal
	}
	workCtx, cancelWork := context.WithCancel(context.Background())
	defer cancelWork()
	var diagnosticStore *diagnostics.Store
	if !c.DiagnosticsDisabled {
		diagnosticStore = diagnostics.New(c.StateDir)
		diagnosticCtx, cancelDiagnostics := context.WithCancel(context.Background())
		go diagnosticStore.Run(diagnosticCtx)
		defer func() { cancelDiagnostics(); diagnosticStore.Close() }()
	}
	if err := journal.Purge(time.Now()); err != nil {
		return err
	}
	pending, err := journal.Pending()
	if err != nil {
		return err
	}
	for _, record := range pending {
		if err := recoverAttempt(ctx, client, journal, record); err != nil {
			fmt.Fprintln(os.Stderr, "reconcile:", err)
		}
	}

	inherited, err := journal.Pending()
	if err != nil {
		return err
	}
	inheritedKeys := map[string]bool{}
	for _, record := range inherited {
		inheritedKeys[record.Key()] = true
	}
	active := &activeAttempts{}
	availabilityChanges := make(chan struct{}, 1)
	services := newServicePool(c)
	services.availabilityChanges = availabilityChanges
	services.xRecovery = inheritedPending(journal.Pending, inheritedKeys)
	services.xEligibility = worker.DefaultXClients().NextEligibility
	capacity := max(services.capacity(), 1)
	stopKeeping := func() {}
	if c.Enabled("x_read") {
		worker.DefaultXClients().ObserveIdentity(services.xIdentityValidated)
		worker.DefaultXClients().Observe(services.xValidated)
		stopKeeping = startXKeeper(workCtx, c, worker.DefaultXClients(), services, xKeepInterval)
	}
	defer func() {
		stopKeeping()
		worker.DefaultXClients().Stop()
	}()
	if c.Enabled("web") {
		go worker.KeepWebEgressFresh(workCtx)
	}
	if c.Enabled("web") && c.WebBrowser {
		tier, stopBrowser := startBrowserTier(workCtx, c)
		defer stopBrowser()
		services.browser = tier
		setNodeBrowser(tier)
		defer setNodeBrowser(nil)
	}
	slots := make(chan struct{}, capacity)
	var running sync.WaitGroup
	status := runtimeStatus{Version: coordinator.Version, State: "running", NodeID: nodeID, Release: coordinator.NodeRelease, Services: []coordinator.ServiceHealth{}}
	counters := &heartbeatCounters{}
	defer func() {
		status.State = "draining"
		status.InFlight = len(slots)

		status.RelayRestUntil = nil
		if services != nil {
			status.Services = services.health()
			status.Accounts = services.accountStatus()
		}
		status.HeartbeatDiagnostics = counters.snapshot(client.Stats())
		_ = saveRuntimeStatus(c.StateDir, status)
		waitForWorkers(&running, cancelWork, 2*time.Minute)
		status.State = "stopped"
		status.InFlight = 0
		if records, err := journal.Pending(); err == nil {
			status.UnresolvedAttempts = len(records)
		}
		if services != nil {
			status.Services = services.health()
			status.Accounts = services.accountStatus()
		}
		_ = saveRuntimeStatus(c.StateDir, status)
	}()
	var mu sync.Mutex
	var restUntil time.Time
	inFlight := map[string]string{}
	advertise := func() (advertisement, error) {
		drained, err := drainRequested(c.StateDir)
		if err != nil {
			return advertisement{}, err
		}
		now := time.Now()
		mu.Lock()
		resting := now.Before(restUntil)
		mu.Unlock()
		h := coordinator.Heartbeat{Version: coordinator.Version, NodeID: nodeID, Profile: c.Profile, State: "available", Bid: c.Bid, Capacity: capacity}
		if resting {
			h.State = "exhausted"
		}
		ad := advertisement{drained: drained, availability: availability{drained: drained, resting: resting}}
		if services != nil {
			h.Services = services.health()
			ad.availability.services = serviceStates(h.Services)
			h.Capacity = 0
			for _, service := range h.Services {
				h.Capacity += service.Capacity
				if service.ConfiguredCapacity != nil {
					h.Capacity += *service.ConfiguredCapacity - service.Capacity
				}
			}
			h.State = "exhausted"
			for _, s := range h.Services {
				if (s.State == "configured" || s.State == "ready") && s.InFlight < s.Capacity {
					h.State = "available"
				}
				for _, operation := range s.OperationAvailability {
					if (s.State == "configured" || s.State == "ready") && operation.RunnableCapacity > 0 {
						h.State = "available"
					}
				}
			}
		}
		if drained {
			h.State = "exhausted"
		}
		if drained || resting {
			blockOperationAvailability(h.Services)
		}
		if ad.journal, err = journal.Capacity(); err != nil {
			return advertisement{}, err
		}

		ad.journalFull = ad.journal.AvailableRecords <= len(slots)
		ad.availability.journalFull = ad.journalFull
		if ad.journalFull {
			h.State = "exhausted"
			for i := range h.Services {
				h.Services[i].State = "exhausted"
			}
			blockOperationAvailability(h.Services)
		}
		ad.heartbeat = h
		return ad, nil
	}

	current := func() availability {
		ad, err := advertise()
		if err != nil {
			return availability{drainUnreadable: true}
		}
		return ad.availability
	}
	postAvailability := func(ctx context.Context) (availability, error) {
		ad, err := advertise()
		if err == nil {
			err = client.Availability(ctx, coordinator.AvailabilityOf(ad.heartbeat))
		}
		if err != nil {

			fmt.Fprintln(os.Stderr, "availability:", err)
		}
		return ad.availability, err
	}
	goodbye := func(reason string, deadline time.Time) {
		goodbyeCtx, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()
		if err := client.Goodbye(goodbyeCtx, nodeID, reason); err != nil {
			fmt.Fprintln(os.Stderr, "goodbye:", err)
		}
	}

	saidGoodbye := false
	sayGoodbye := func(reason string) {
		if !saidGoodbye {
			goodbye(reason, time.Now().Add(coordinator.GoodbyeTimeout))
			saidGoodbye = true
		}
	}

	defer func() {
		reason := coordinator.GoodbyeStop
		if ctx.Err() != nil {
			reason = stopReason()
		}
		sayGoodbye(reason)
	}()

	reject := func(offer coordinator.OfferAttempt, reason string) {
		fmt.Fprintln(os.Stderr, "offer: rejected ("+reason+")")
		running.Add(1)
		go func() {
			defer running.Done()
			rejectCtx, cancel := context.WithTimeout(workCtx, rejectTimeout)
			defer cancel()
			if err := client.Reject(rejectCtx, offer, reason); err != nil {
				fmt.Fprintln(os.Stderr, "offer: rejection not delivered:", err)
			}
		}()
	}

	start := func(l coordinator.Lease) {
		observation := beginLeaseDiagnostics(diagnosticStore, l)
		attemptCtx := observation.Context(workCtx)
		endWorkerAcquire := diagnostics.Start(attemptCtx, "worker_acquire", 0)
		select {
		case slots <- struct{}{}:
			endWorkerAcquire("success")
		default:

			endWorkerAcquire("rejected")
			observation.Finish("rejected")
			if l.AcceptanceRequired {
				reject(l.OfferAttempt(), coordinator.RejectNoSlot)
			} else if err := rejectLease(coordinator.WithoutAcceptRetry(workCtx), client, journal, l, "service_unavailable"); err != nil {
				fmt.Fprintln(os.Stderr, "rejection:", err)
			}
			return
		}
		selected := c
		var account *accountLease
		serviceAvailable := true
		if services != nil {
			endAccountAcquire := diagnostics.Start(attemptCtx, "account_acquire", 0)
			if l.ServiceType == "x_read" && l.XRequest != nil {
				account, serviceAvailable = services.acquireAccount(l.ServiceType, l.XRequest.Operation)
			} else if l.ServiceType == "reddit_read" && l.RedditRequest != nil {
				account, serviceAvailable = services.acquireAccount(l.ServiceType, l.RedditRequest.Operation)
			} else if l.ServiceType == "web" && l.WebRequest != nil && l.WebRequest.Mode == "browser" {

				account, serviceAvailable = services.acquireAccount(l.ServiceType, "browser")
			} else {
				account, serviceAvailable = services.acquireAccount(l.ServiceType)
			}
			if serviceAvailable {
				endAccountAcquire("success")
				services.bindCoordinatorLease(account, l)
				selected = account.config
			} else {
				endAccountAcquire("service_unavailable")
			}
		}
		if !serviceAvailable && l.AcceptanceRequired {

			<-slots
			observation.Finish("rejected")
			reason := coordinator.RejectNoAccount
			if l.ServiceType == "web" {
				reason = coordinator.RejectNoSlot
			}
			reject(l.OfferAttempt(), reason)
			return
		}
		mu.Lock()
		inFlight[l.JobID] = l.Attempt
		mu.Unlock()

		key := attempts.Record{JobID: l.JobID, Attempt: l.Attempt, Fence: l.Fence}.Key()
		active.add(key)
		running.Add(1)
		go func() {
			defer running.Done()
			defer active.done(key)
			defer func() {
				<-slots

				select {
				case availabilityChanges <- struct{}{}:
				default:
				}
			}()
			defer func() {
				mu.Lock()
				delete(inFlight, l.JobID)
				mu.Unlock()
			}()
			var code string
			var err error
			if !serviceAvailable {

				code = "service_unavailable"
				err = rejectLease(attemptCtx, client, journal, l, code)
			} else {
				code, err = submitLease(attemptCtx, client, selected, l, journal)
				if services != nil {
					if err != nil && code == "" {
						services.finishAccount(account, "report_pending")
					} else {
						services.finishAccount(account, code)
					}
				}
			}
			observation.Finish(diagnosticOutcome(attemptCtx, code, err))
			if restsNode(services != nil, code) {
				mu.Lock()
				restUntil = time.Now().Add(capacityRest)
				mu.Unlock()
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, submitStage(err)+":", err)
			} else if c.LocalFixture {
				fmt.Printf("fixture job %s: %s\n", l.JobID, map[bool]string{true: "failed (" + code + ")", false: "submitted"}[code != ""])
			}
		}()
	}

	takeOffers := func(reply coordinator.HeartbeatReply) (bool, error) {
		for _, offer := range reply.Unreadable {
			reject(offer, coordinator.RejectInvalidOffer)
		}
		if len(reply.Leases) == 0 {
			return false, nil
		}

		drained, err := drainRequested(c.StateDir)
		if err != nil {
			return false, err
		}
		draining := drained || ctx.Err() != nil
		rejectedForDrain := false
		for _, l := range reply.Leases {

			mu.Lock()
			attempt, held := inFlight[l.JobID]
			mu.Unlock()
			if held {
				if attempt != l.Attempt {
					reject(l.OfferAttempt(), coordinator.RejectBusy)
				}
				continue
			}
			if draining {
				rejectedForDrain = true
				if l.AcceptanceRequired {
					reject(l.OfferAttempt(), coordinator.RejectDraining)
				} else if err := rejectLease(coordinator.WithoutAcceptRetry(workCtx), client, journal, l, "service_unavailable"); err != nil {
					fmt.Fprintln(os.Stderr, "drain rejection:", err)
				}
				continue
			}
			if l.AcceptanceRequired {
				if err := coordinator.ValidOffer(l, time.Now()); err != nil {

					reject(l.OfferAttempt(), coordinator.RejectInvalidOffer)
					continue
				}
			}
			start(l)
		}
		return rejectedForDrain, nil
	}
	clock := &clockWatch{}
	clock.jumped()
	refresh := func() {
		status.HeartbeatDiagnostics = counters.snapshot(client.Stats())
		_ = saveRuntimeStatus(c.StateDir, status)
	}

	wake := func(reason string) {
		client.ResetConnections()
		failures.reset()
		counters.wake(reason)
		fmt.Fprintln(os.Stderr, "heartbeat: awake ("+reason+"); reconnecting")
	}

	sleep := func() bool {
		counters.sleeps.Add(1)
		for {
			outcome, reason := waitFor(ctx, sleepPauseLimit, commands, clock, refresh)
			switch outcome {
			case waitStopped:
				return false
			case waitWake:
				wake(reason)
				return true
			case waitElapsed:
				wake("timeout")
				return true
			}
		}
	}

	pause := func(d time.Duration) bool {
		outcome, reason := waitFor(ctx, d, commands, clock, refresh)
		switch outcome {
		case waitStopped:
			return false
		case waitWake:
			wake(reason)
		case waitSleep:
			sayGoodbye(coordinator.GoodbyeSleep)
			return sleep()
		}
		return true
	}
	lastPurge := time.Now()

	reconcile := &idleReconciler{next: time.Now().Add(reconcileInterval)}
	advertisedDrained, firstHeartbeat := false, true
	for ctx.Err() == nil {

		if time.Since(lastPurge) >= reconcileInterval && !reconcile.busy() {
			if err := journal.Purge(time.Now()); err != nil {
				return err
			}
			lastPurge = time.Now()
		}

		if reconcile.due(time.Now()) {
			if err := reconcile.start(ctx, client, journal, active.snapshot(), &running); err != nil {
				return err
			}
		}
		ad, err := advertise()
		if err != nil {
			return err
		}
		if ad.journalFull != status.JournalFull {
			if ad.journalFull {
				fmt.Fprintln(os.Stderr, "journal: receipt journal full; advertising exhausted until receipts clear")
			} else {
				fmt.Fprintln(os.Stderr, "journal: receipt journal has room again")
			}
		}
		status.State = "running"
		if ad.drained {
			status.State = "draining"
		}
		status.JournalCapacity = &ad.journal
		status.JournalFull = ad.journalFull
		status.Services = ad.heartbeat.Services
		if services != nil {
			status.Accounts = services.accountStatus()
			status.WebLimit = services.webLimitStatus()
		}
		status.InFlight = len(slots)
		if records, err := journal.Pending(); err != nil {
			return err
		} else {
			status.UnresolvedAttempts = len(records)
		}
		status.RelayHalted = worker.RelayHalted()
		status.RelayRestUntil = nil
		if until := worker.RelayRestUntil(); !until.IsZero() {
			until = until.UTC()
			status.RelayRestUntil = &until
		}
		status.observeRelease(client.Release())
		status.HeartbeatDiagnostics = counters.snapshot(client.Stats())
		if err := saveRuntimeStatus(c.StateDir, status); err != nil {
			return err
		}

		if ad.drained && !advertisedDrained && !firstHeartbeat {
			sayGoodbye(drainGoodbyeReason(c.StateDir))
		}
		advertisedDrained, firstHeartbeat = ad.drained, false

		h := ad.heartbeat
		h.WaitSeconds = coordinator.HeartbeatWaitSeconds
		saidGoodbye = false
		pollCtx, cancelPoll := context.WithCancelCause(context.Background())
		watched := make(chan watchResult, 1)
		go func() {
			watched <- watchHeartbeat(pollCtx, cancelPoll, pollWatch{stop: ctx, sent: ad.availability, current: current, changes: availabilityChanges, owner: commands, clock: clock,
				post: postAvailability, goodbye: goodbye, stopReason: stopReason, drainReason: func() string { return drainGoodbyeReason(c.StateDir) }})
		}()
		counters.polls.Add(1)
		polled := time.Now()
		reply, err := client.Poll(pollCtx, h)
		cancelPoll(nil)
		watch := <-watched
		saidGoodbye = saidGoodbye || watch.goodbye
		status.observeRelease(client.Release())
		if err == nil {
			failures.reset()
			at := time.Now().UTC()
			status.LastHeartbeatAt, status.LastHeartbeatOKAt, status.HeartbeatErrorClass = at, &at, ""
			counters.lastPoll.Store(int64(time.Since(polled)))
			if reply.Node != nil {
				status.observeDispatch(*reply.Node, time.Now())
			}
		}

		drainRejected, offerErr := takeOffers(reply)
		if offerErr != nil {
			return offerErr
		}
		switch watch.cause {
		case errPollStopping:
			continue
		case errPollSleep:
			sleep()
			continue
		case errPollWake:
			wake(watch.wakeReason)
			continue
		case errPollDrained, errHeartbeatStale:

			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				continue
			}

			fmt.Fprintln(os.Stderr, "heartbeat:", err)
			status.HeartbeatErrorClass = coordinator.ErrorClass(err)
			counters.failures.Add(1)
			pause(failures.next(err))
			continue
		}
		switch {
		case drainRejected:

			pause(drainRejectDelay)
		case len(reply.Leases) == 0 && reply.RetryAfter > 0:

			pause(coordinator.RetryAfterWait(reply.RetryAfter))
		}

	}
	return nil
}

type advertisement struct {
	heartbeat    coordinator.Heartbeat
	availability availability
	drained      bool
	journal      attempts.Capacity
	journalFull  bool
}

func servableDeclineReason(c config.Config, l coordinator.Lease) string {
	browser := currentBrowser()
	switch {
	case worker.RelayPaused():
		return coordinator.RejectOther
	case l.ServiceType == "web" && l.WebRequest != nil && l.WebRequest.Mode == "browser" && !(c.WebBrowser && browser != nil && browser.Status().Ready):
		return coordinator.RejectNoSlot
	}
	return coordinator.RejectInvalidOffer
}

func submitLease(ctx context.Context, client *coordinator.Client, c config.Config, l coordinator.Lease, journal *attempts.Journal) (string, error) {
	if !c.LocalFixture && !l.AcceptanceRequired {
		return "invalid_lease", errors.New("community provider work requires funded acceptance")
	}
	if _, err := coordinator.JobPath(l.JobID, "proven"); err != nil {
		return "invalid_lease", err
	}
	if l.ServiceType != "x_read" && l.ServiceType != "reddit_read" && l.ServiceType != "web" {
		declineOffer(ctx, client, l, coordinator.RejectInvalidOffer)
		return "invalid_lease", errors.New("unsupported service type")
	}
	if l.ServiceType == "x_read" && !worker.XOfferServable(c, l.XPayload) {
		declineOffer(ctx, client, l, servableDeclineReason(c, l))
		return "invalid_lease", errors.New("x_read offer asks for a proof mode this node does not serve")
	}
	if l.ServiceType == "reddit_read" && !worker.RedditOfferServable(c, l.RedditPayload) {
		declineOffer(ctx, client, l, servableDeclineReason(c, l))
		return "invalid_lease", errors.New("reddit_read offer asks for a proof mode this node does not serve")
	}
	if l.ServiceType == "web" && !worker.WebOfferServable(c, l, currentBrowser()) {
		declineOffer(ctx, client, l, servableDeclineReason(c, l))
		return "invalid_lease", errors.New("web offer asks for a proof mode this node does not serve")
	}
	record, err := attemptRecord(l)
	if err != nil {
		return "invalid_lease", err
	}
	if c.LocalAccountID != "" {
		record.ProviderAccountID, record.ProviderService = c.LocalAccountID, l.ServiceType
	}
	if l.AcceptanceRequired {
		if err := coordinator.ValidOffer(l, time.Now()); err != nil {
			declineOffer(ctx, client, l, coordinator.RejectInvalidOffer)
			return "invalid_lease", err
		}
	}
	if err := journal.BeginContext(ctx, record); err != nil {
		return "", err
	}
	if l.AcceptanceRequired {
		if l.ServiceType == "x_read" && (l.XRequest == nil || c.AccountReady != nil && !c.AccountReady(l.XRequest.Operation)) {
			if err := journal.TerminalContext(ctx, record); err != nil {
				return "service_unavailable", err
			}
			declineOffer(ctx, client, l, coordinator.RejectNoAccount)
			return "service_unavailable", errors.New("X account eligibility changed before acceptance")
		}
		if l.ServiceType == "reddit_read" && (l.RedditRequest == nil || c.AccountReady != nil && !c.AccountReady(l.RedditRequest.Operation)) {
			if err := journal.TerminalContext(ctx, record); err != nil {
				return "service_unavailable", err
			}
			declineOffer(ctx, client, l, coordinator.RejectNoAccount)
			return "service_unavailable", errors.New("Reddit account eligibility changed before acceptance")
		}
		predial := webWorker(c).StartPredial(ctx, l)
		defer predial.Cancel()
		endAccept := diagnostics.Start(ctx, "accept_http", 0)
		l, err = client.Accept(ctx, l)
		endAccept(diagnosticOutcome(ctx, "", err))
		if err != nil {
			if coordinator.AcceptRefused(err) {
				if terminalErr := journal.TerminalContext(ctx, record); terminalErr != nil {
					return "", &stageError{"accept", terminalErr}
				}
			}
			return "", &stageError{"accept", err}
		}
		ctx = predial.Accepted(ctx, l)
	}
	if l.AcceptanceRequired {
		if limit := worker.ProofSampleLimit(c, l); limit > 0 {
			ctx = worker.WithProofObserver(ctx, func() (func(attempts.ProofSample) error, error) {
				ordinal, err := journal.BeginProofContext(ctx, record, limit)
				if err != nil {
					return nil, err
				}
				return func(sample attempts.ProofSample) error {
					sample.Ordinal = ordinal
					return journal.CompleteProofContext(ctx, record, sample)
				}, nil
			})
		}
	}
	var body any
	code := ""
	var webReport worker.WebReport
	endWorker := diagnostics.Start(ctx, "worker", 0)
	if !c.Enabled(l.ServiceType) {
		code = "service_unavailable"
	} else if l.ServiceType == "x_read" {
		code = worker.X{Config: c}.Run(ctx, l)
	} else if l.ServiceType == "reddit_read" {
		code = worker.Reddit{Config: c}.Run(ctx, l)
	} else if l.ServiceType == "web" {
		w := webWorker(c)
		if w.Browser == nil {
			w.Browser = currentBrowser()
		}
		if w.Upload == nil && client != nil {
			w.Upload = logBrowserUpload(client.UploadBrowserResult, os.Stderr)
		}
		webReport = w.Report(ctx, l)
		code = webReport.Code
	} else {
		code = "invalid_lease"
	}
	if code != "" {
		failure := coordinator.Failure{Version: coordinator.Version, Attempt: l.Attempt, Fence: l.Fence, Code: code}
		if code == "page_too_large" {
			failure.Stage, failure.ObservedBytes = webReport.Stage, webReport.ObservedBytes
		}
		body = failure
	} else {
		body = coordinator.Proven{Version: coordinator.Version, Attempt: l.Attempt, Fence: l.Fence}
	}
	endWorker(diagnosticOutcome(ctx, code, nil))
	endPrepare := diagnostics.Start(ctx, "report_prepare", 0)
	raw, err := json.Marshal(body)
	endPrepare(diagnosticOutcome(ctx, "", err))
	if err != nil {
		return code, err
	}
	kind := "proven"
	if code != "" {
		kind = "fail"
	}
	ready := journal.ReadyContext
	if l.AcceptanceRequired {
		ready = journal.ReadyAfterProofContext
	}
	record, err = ready(ctx, record, kind, raw)
	if err != nil {
		return code, err
	}
	deadline := l.LeaseDeadline
	if l.SettlementDeadline.Before(deadline) {
		deadline = l.SettlementDeadline
	}
	if err = submitReport(ctx, client, journal, record, deadline.Add(-worker.ReportMargin(l.ServiceType))); err != nil {
		return code, &stageError{"report", err}
	}
	return code, nil
}

type stageError struct {
	stage string
	err   error
}

func (e *stageError) Error() string { return e.err.Error() }
func (e *stageError) Unwrap() error { return e.err }

func submitStage(err error) string {
	var stage *stageError
	if errors.As(err, &stage) {
		return stage.stage
	}
	return "submit"
}
