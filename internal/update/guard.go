package update

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/teslashibe/scarlett-node/internal/localfs"
)

type Guard struct {
	State   StateFile
	Updates string

	Install   func(ctx context.Context, p *Pending) error
	Restore   func(ctx context.Context, p *Pending) error
	Launch    func(app string) error
	Alive     func(pid int) bool
	Terminate func(pid int, force bool)

	NodeStopped func() bool
	ExitWait    time.Duration
	HealthWait  time.Duration

	QuitWait time.Duration
	NodeWait time.Duration
	Poll     time.Duration
	Log      io.Writer
}

func NewGuard(state StateFile, updates string) *Guard {
	g := &Guard{State: state, Updates: updates, Launch: launchApp, Alive: processAlive, Terminate: terminateProcess,
		ExitWait: 60 * time.Second, HealthWait: 5 * time.Minute, QuitWait: 150 * time.Second, NodeWait: 3 * time.Minute,
		Poll: 2 * time.Second, Log: io.Discard}
	g.Install, g.Restore = g.install, g.restore
	g.NodeStopped = func() bool { return NodeStopped(filepath.Dir(state.Path)) }
	return g
}

func NodeStopped(stateDir string) bool {
	path := filepath.Join(stateDir, "attempts", ".lock")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return true
	}
	lock, err := localfs.LockPrivate(path)
	if err != nil {
		return false
	}
	_ = lock.Close()
	return true
}

func (g *Guard) logf(format string, args ...any) {
	fmt.Fprintf(g.Log, time.Now().UTC().Format(time.RFC3339)+" update guard: "+format+"\n", args...)
}

var errNotThisInstall = errors.New("the pending update is no longer the one this guard installed")

func sameInstall(p, q *Pending) bool {
	return q != nil && q.From == p.From && q.To == p.To
}

func provedHealthy(s State, p *Pending) bool {
	if sameInstall(p, s.Pending) {
		return s.Pending.Phase == PhaseHealthy
	}
	return s.Installed == p.To
}

func (g *Guard) changePending(p *Pending, change func(*State)) (State, error) {
	s, err := g.State.Update(func(s *State) error {
		if !sameInstall(p, s.Pending) {
			return errNotThisInstall
		}
		change(s)
		return nil
	})
	if errors.Is(err, errNotThisInstall) {
		g.logf("left the update state alone: %v", err)
	}
	return s, err
}

func (g *Guard) setPhase(p *Pending, phase, reason string, change func(*State)) (State, error) {
	return g.changePending(p, func(s *State) {
		s.Pending.Phase, s.Pending.Reason = phase, reason
		if change != nil {
			change(s)
		}
	})
}

func (g *Guard) waitExit(pid int, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for pid > 0 && g.Alive(pid) {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(g.Poll / 4)
	}
	return true
}

func (g *Guard) Run(ctx context.Context) error {
	s, err := g.State.Read()
	if err != nil {
		return err
	}
	p := s.Pending
	if p == nil || p.Phase != PhaseHandoff || (p.Kind != "mac-app" && p.Kind != "nsis") || p.App == "" || p.Staged == "" {
		return errors.New("no desktop update is waiting for the guard")
	}
	pid := os.Getpid()
	if _, err = g.changePending(p, func(s *State) { s.Pending.GuardPID = pid }); err != nil {
		return err
	}

	markFailed := func(s *State) { s.MarkFailed(p.To) }
	if !g.waitExit(p.AppPID, g.ExitWait) {
		g.logf("the app did not exit; nothing was replaced")
		_, err = g.setPhase(p, PhaseFailed, CodeBusy, markFailed)
		return err
	}
	g.logf("installing %s over %s", p.To, p.From)
	if err = g.Install(ctx, p); err != nil {
		g.logf("install failed: %v", err)
		_, _ = g.setPhase(p, PhaseFailed, CodeOf(err), markFailed)
		return errors.Join(err, g.Launch(p.App))
	}
	if _, err = g.setPhase(p, PhaseInstalled, "", func(s *State) { s.Pending.Previous = p.Previous; s.Pending.AppPID = 0 }); err != nil {
		return err
	}
	if err = g.Launch(p.App); err != nil {
		g.logf("relaunch failed: %v", err)
		return g.rollback(ctx, p, "launch_failed")
	}
	deadline := time.Now().Add(g.HealthWait)
	for {
		time.Sleep(g.Poll)
		current, err := g.State.Read()
		switch {
		case err != nil:

			g.logf("reading the update state: %v", err)
		case provedHealthy(current, p):
			g.logf("%s reported healthy", p.To)
			g.cleanup(p)
			return nil
		case !sameInstall(p, current.Pending):
			return g.rollback(ctx, p, "state_lost")
		case current.Pending.Phase == PhaseUnhealthy:
			return g.rollback(ctx, p, current.Pending.Reason)
		case current.Pending.Phase == PhaseVerifying && current.Pending.AppPID > 0 && !g.Alive(current.Pending.AppPID):
			return g.rollback(ctx, p, "app_exited")
		}
		if time.Now().After(deadline) {
			if err != nil {
				return g.rollback(ctx, p, "state_lost")
			}
			return g.rollback(ctx, p, "health_timeout")
		}
	}
}

func (g *Guard) rollback(ctx context.Context, p *Pending, reason string) error {
	if reason == "" {
		reason = "unhealthy"
	}

	current, err := g.State.Read()
	if err == nil && provedHealthy(current, p) {
		g.logf("%s reported healthy", p.To)
		g.cleanup(p)
		return nil
	}
	g.logf("rolling back %s to %s: %s", p.To, p.From, reason)
	stopped := false
	if err == nil && sameInstall(p, current.Pending) && current.Pending.AppPID > 0 && g.Alive(current.Pending.AppPID) {
		app := current.Pending.AppPID

		if current.Pending.Phase == PhaseUnhealthy {
			g.waitExit(app, g.QuitWait)
		}
		if g.Alive(app) {
			stopped = true
			g.Terminate(app, false)
			if !g.waitExit(app, 30*time.Second) {
				g.Terminate(app, true)
				g.waitExit(app, 10*time.Second)
			}
		}
	}

	if g.NodeStopped != nil {
		deadline := time.Now().Add(g.NodeWait)
		for !g.NodeStopped() && time.Now().Before(deadline) {
			time.Sleep(g.Poll)
		}
	}

	if current, err := g.State.Read(); err == nil && provedHealthy(current, p) {
		g.logf("%s reported healthy while stopping; keeping it", p.To)
		g.cleanup(p)
		if stopped {
			return g.Launch(p.App)
		}
		return nil
	}
	if err := g.Restore(ctx, p); err != nil {

		g.logf("restore failed: %v", err)
		_, stateErr := g.setPhase(p, PhaseFailed, "restore_failed", func(s *State) { s.MarkFailed(p.To) })
		return errors.Join(err, stateErr, g.Launch(p.App))
	}
	_, stateErr := g.setPhase(p, PhaseRolledBack, reason, func(s *State) { s.MarkFailed(p.To) })
	launchErr := g.Launch(p.App)
	return errors.Join(stateErr, launchErr)
}

func besideAppStagingRoot(app string) string {
	return filepath.Join(filepath.Dir(app), ".Scarlett Node.update")
}

func (g *Guard) cleanup(p *Pending) {
	keep := map[string]bool{}
	for _, path := range []string{p.Previous, filepath.Join(g.Updates, "installed", p.To+".exe")} {
		if path != "" {
			keep[path] = true
			keep[filepath.Dir(path)] = true
		}
	}
	entries, _ := os.ReadDir(g.Updates)
	for _, entry := range entries {
		path := filepath.Join(g.Updates, entry.Name())
		if entry.Name() == "installed" {
			cached, _ := os.ReadDir(path)
			for _, c := range cached {
				if !keep[filepath.Join(path, c.Name())] {
					_ = os.Remove(filepath.Join(path, c.Name()))
				}
			}
			continue
		}

		if keep[path] || entry.Name() == "guard" || entry.Name() == "guard.log" {
			continue
		}
		_ = os.RemoveAll(path)
	}
	if p.Kind == "mac-app" && p.Previous != "" {

		root := filepath.Dir(filepath.Dir(p.Previous))
		if root == besideAppStagingRoot(p.App) {
			siblings, _ := os.ReadDir(root)
			for _, s := range siblings {
				if path := filepath.Join(root, s.Name()); path != filepath.Dir(p.Previous) {
					_ = os.RemoveAll(path)
				}
			}
		}
	}
}
