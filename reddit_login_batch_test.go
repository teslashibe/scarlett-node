package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/teslashibe/scarlett-node/internal/worker"
)

func TestRedditBatchSelectionBoundsAndDuplicates(t *testing.T) {
	dir := setupRedditLoginState(t)
	ctrl := newRedditLoginBatchController(dir, &fakeRedditBackend{}, nil)

	// Empty selection rejected.
	if resp := ctrl.handle(context.Background(), redditBatchMessage{Action: "start", IDs: nil}); resp.Status != "error" || resp.Code != "invalid_input" {
		t.Fatalf("empty selection accepted: %+v", resp)
	}
	// Duplicate IDs rejected.
	if resp := ctrl.handle(context.Background(), redditBatchMessage{Action: "start", IDs: []string{"r01", "r01"}}); resp.Status != "error" || resp.Code != "invalid_input" {
		t.Fatalf("duplicate IDs accepted: %+v", resp)
	}
	// 101 IDs rejected.
	over := make([]string, 101)
	for i := range over {
		over[i] = fmt.Sprintf("r%03d", i+1)
	}
	if resp := ctrl.handle(context.Background(), redditBatchMessage{Action: "start", IDs: over}); resp.Status != "error" || resp.Code != "invalid_input" {
		t.Fatalf("101-account batch accepted: %+v", resp)
	}
	// Exactly 100 IDs accepted.
	hundred := over[:100]
	resp := ctrl.handle(context.Background(), redditBatchMessage{Action: "start", IDs: hundred})
	if resp.Status != "active" || len(resp.Accounts) != 100 || resp.CurrentID != "r001" {
		t.Fatalf("100-account batch rejected: %+v", resp)
	}
	info, err := os.Stat(redditBatchPath(dir))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("batch state file not 0600: %v %v", info, err)
	}
}

func TestRedditBatchStrictSequentialOrderingChallengePauseAndResumeAcrossRestart(t *testing.T) {
	dir := setupRedditLoginState(t)
	now := time.Now().UTC().Truncate(time.Second)

	// Pre-register r01 to prove existing sessions are preserved and skipped.
	seed := newRedditLoginOperation(dir, &fakeRedditBackend{
		startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			return validFakeRedditResult("r01"), nil
		},
	})
	seed.verify = func(_ context.Context, _ worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		return worker.VerifiedRedditIdentity{ID: "t2_r01", Username: "User01"}, nil
	}
	if st := seed.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r01", Username: "User01", Password: "pw"}); st.Status != "updated" {
		t.Fatalf("seed r01 failed: %+v", st)
	}
	reg, _ := loadAccounts(accountFilePath(dir))
	r01Path := reg.Accounts[0].Path
	r01Before, _ := readLocalFile(r01Path, 65536)

	verify := func(_ context.Context, s worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		switch s.Token {
		case "tok-r02":
			return worker.VerifiedRedditIdentity{ID: "t2_r02", Username: "User02"}, nil
		case "tok-r03":
			return worker.VerifiedRedditIdentity{ID: "t2_r03", Username: "User03"}, nil
		default:
			return worker.VerifiedRedditIdentity{ID: "t2_r01", Username: "User01"}, nil
		}
	}

	backend1 := &fakeRedditBackend{
		startFn: func(_ context.Context, r redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			if r.Username == "User02" {
				return &redditBrowserLoginResult{
					Challenge: &redditBrowserLoginChallenge{ID: "ch-r02", Method: "browser_challenge", ExpiresAt: now.Add(5 * time.Minute)},
				}, nil
			}
			return validFakeRedditResult("r03"), nil
		},
		continueFn: func(_ context.Context, _ redditBrowserLoginOperation, challengeID, _ string) (*redditBrowserLoginResult, error) {
			if challengeID == "ch-r02" {
				return validFakeRedditResult("r02"), nil
			}
			return nil, &redditBrowserLoginError{Kind: "login_failed"}
		},
	}
	ctrl1 := newRedditLoginBatchController(dir, backend1, verify)
	ctrl1.now = func() time.Time { return now }

	// Start batch with [r01, r02, r03]: r01 is already registered so current skips to r02!
	resp := ctrl1.handle(context.Background(), redditBatchMessage{Action: "start", IDs: []string{"r01", "r02", "r03"}})
	if resp.Status != "active" || resp.CurrentID != "r02" || resp.Accounts[0].State != redditBatchStateSuccess || resp.Accounts[1].State != redditBatchStatePending {
		t.Fatalf("unexpected initial batch state: %+v", resp)
	}
	// Out-of-order step (r03 before r02) must be rejected.
	if bad := ctrl1.handle(context.Background(), redditBatchMessage{Action: "step", ID: "r03", Username: "User03", Password: "pw"}); bad.Status != "error" {
		t.Fatalf("out-of-order step accepted: %+v", bad)
	}
	// Step r02 -> pauses on challenge.
	resp = ctrl1.handle(context.Background(), redditBatchMessage{Action: "step", ID: "r02", Username: "User02", Password: "pw"})
	if resp.Status != "challenge" || resp.CurrentID != "r02" || resp.Accounts[1].State != redditBatchStateChallenge {
		t.Fatalf("expected challenge pause on r02: %+v", resp)
	}
	// Repeated start for the same IDs is idempotent and does not advance past r02.
	resp = ctrl1.handle(context.Background(), redditBatchMessage{Action: "start", IDs: []string{"r01", "r02", "r03"}})
	if resp.Status != "challenge" || resp.CurrentID != "r02" || backend1.startCalls != 1 {
		t.Fatalf("repeated start duplicated work or advanced: %+v startCalls=%d", resp, backend1.startCalls)
	}
	// Complete r02 challenge -> imports r02 and advances current to r03.
	resp = ctrl1.handle(context.Background(), redditBatchMessage{Action: "continue", ID: "r02", ChallengeID: "ch-r02"})
	if resp.Status != "active" || resp.CurrentID != "r03" || resp.Accounts[1].State != redditBatchStateSuccess || resp.Accounts[2].State != redditBatchStatePending {
		t.Fatalf("r02 did not advance to r03 after completion: %+v", resp)
	}

	// Simulate node restart with a brand new controller instance.
	backend2 := &fakeRedditBackend{
		startFn: func(_ context.Context, r redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			if r.Username != "User03" {
				t.Fatalf("unexpected login after restart for %q", r.Username)
			}
			return validFakeRedditResult("r03"), nil
		},
	}
	ctrl2 := newRedditLoginBatchController(dir, backend2, verify)
	ctrl2.now = func() time.Time { return now }

	// Resume after restart picks up at r03 without re-running r01 or r02.
	resp = ctrl2.handle(context.Background(), redditBatchMessage{Action: "resume"})
	if resp.Status != "active" || resp.CurrentID != "r03" || resp.Accounts[0].State != redditBatchStateSuccess || resp.Accounts[1].State != redditBatchStateSuccess {
		t.Fatalf("resume after restart lost progress: %+v", resp)
	}
	// Step r03 -> completes entire batch.
	resp = ctrl2.handle(context.Background(), redditBatchMessage{Action: "step", ID: "r03", Username: "User03", Password: "pw"})
	if resp.Status != "completed" || resp.CurrentID != "" || resp.Accounts[2].State != redditBatchStateSuccess {
		t.Fatalf("batch did not complete on r03: %+v", resp)
	}
	// Repeated resume after completion is idempotent and does not duplicate work.
	resp = ctrl2.handle(context.Background(), redditBatchMessage{Action: "resume"})
	if resp.Status != "completed" || backend2.startCalls != 1 {
		t.Fatalf("repeated resume duplicated work: %+v startCalls=%d", resp, backend2.startCalls)
	}
	// Existing r01 session was never overwritten.
	r01After, _ := readLocalFile(r01Path, 65536)
	if !bytes.Equal(r01Before, r01After) {
		t.Fatal("existing r01 session was overwritten by batch")
	}
}

func TestRedditBatchDoesNotAdvanceOnFailureAndSupportsCancel(t *testing.T) {
	dir := setupRedditLoginState(t)
	now := time.Now()
	backend := &fakeRedditBackend{
		startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			return nil, &redditBrowserLoginError{Kind: "login_failed"}
		},
	}
	ctrl := newRedditLoginBatchController(dir, backend, nil)
	ctrl.now = func() time.Time { return now }

	ctrl.handle(context.Background(), redditBatchMessage{Action: "start", IDs: []string{"r01", "r02"}})
	resp := ctrl.handle(context.Background(), redditBatchMessage{Action: "step", ID: "r01", Username: "User01", Password: "bad"})
	if resp.CurrentID != "r01" || resp.Accounts[0].State != redditBatchStateFailed || resp.Accounts[1].State != redditBatchStatePending {
		t.Fatalf("batch advanced past failed account r01: %+v", resp)
	}
	// Cancel leaves batch state consistent and does not mark r01 succeeded.
	resp = ctrl.handle(context.Background(), redditBatchMessage{Action: "cancel"})
	if resp.Status != "cancelled" || resp.Accounts[0].State != redditBatchStateFailed || resp.Accounts[1].State != redditBatchStatePending {
		t.Fatalf("unexpected cancel state: %+v", resp)
	}
}

func TestRedditBatchCancelAndPipeCloseInterruptRunningStep(t *testing.T) {
	t.Run("cancel_message", func(t *testing.T) {
		_ = setupRedditLoginState(t)
		started := make(chan struct{})
		cancelled := make(chan struct{})
		backend := &fakeRedditBackend{
			startFn: func(ctx context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
				close(started)
				<-ctx.Done()
				close(cancelled)
				return nil, ctx.Err()
			},
		}
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- redditLoginBatchCommandWithBackend(nil, inR, outW, backend, nil)
			_ = outW.Close()
		}()
		reader := bufio.NewReader(outR)
		if _, err := io.WriteString(inW, `{"action":"start","ids":["r01","r02"]}`+"\n"); err != nil {
			t.Fatal(err)
		}
		if _, err := reader.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(inW, `{"action":"step","id":"r01","username":"User01","password":"pw"}`+"\n"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("batch step did not start")
		}
		// Send cancel while step is blocked in Start.
		if _, err := io.WriteString(inW, `{"action":"cancel"}`+"\n"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-cancelled:
		case <-time.After(3 * time.Second):
			t.Fatal("cancel message did not interrupt running batch step")
		}
		// Read step response and cancel response, then close stdin.
		if _, err := reader.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		var resp redditBatchResponse
		if err := json.Unmarshal([]byte(line), &resp); err != nil || resp.Status != "cancelled" {
			t.Fatalf("expected cancelled response, got %q (err=%v)", line, err)
		}
		_ = inW.Close()
		if err := <-done; err != nil {
			t.Fatalf("batch command failed: %v", err)
		}
		if backend.cancelCalls < 1 {
			t.Fatalf("expected browser hold Cancel, got %d", backend.cancelCalls)
		}
	})

	t.Run("pipe_close", func(t *testing.T) {
		_ = setupRedditLoginState(t)
		started := make(chan struct{})
		cancelled := make(chan struct{})
		backend := &fakeRedditBackend{
			startFn: func(ctx context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
				close(started)
				<-ctx.Done()
				close(cancelled)
				return nil, ctx.Err()
			},
		}
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- redditLoginBatchCommandWithBackend(nil, inR, outW, backend, nil)
			_ = outW.Close()
		}()
		reader := bufio.NewReader(outR)
		_, _ = io.WriteString(inW, `{"action":"start","ids":["r01"]}`+"\n")
		_, _ = reader.ReadString('\n')
		_, _ = io.WriteString(inW, `{"action":"step","id":"r01","username":"User01","password":"pw"}`+"\n")
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("batch step did not start")
		}
		_ = inW.Close()
		select {
		case <-cancelled:
		case <-time.After(3 * time.Second):
			t.Fatal("closing stdin pipe did not cancel running batch step")
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("batch command returned error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("batch command did not exit after stdin close")
		}
		if backend.cancelCalls < 1 {
			t.Fatalf("expected browser hold Cancel on EOF, got %d", backend.cancelCalls)
		}
	})
}

func TestRedditBatchRestartResumeAndContinueWithNodeRSPayloads(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("restart_then_resume_harvests_stored_username", func(t *testing.T) {
		dir := setupRedditLoginState(t)
		verify := func(_ context.Context, _ worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
			return worker.VerifiedRedditIdentity{ID: "t2_r01", Username: "User01"}, nil
		}
		// Pre-restart: step pauses in challenge and stores expected username.
		ctrl1 := newRedditLoginBatchController(dir, &fakeRedditBackend{
			startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
				return &redditBrowserLoginResult{
					Challenge: &redditBrowserLoginChallenge{ID: "ch-r01", Method: "browser_challenge", ExpiresAt: now.Add(5 * time.Minute)},
				}, nil
			},
		}, verify)
		ctrl1.now = func() time.Time { return now }
		ctrl1.handle(context.Background(), redditBatchMessage{Action: "start", IDs: []string{"r01", "r02"}})
		resp := ctrl1.handle(context.Background(), redditBatchMessage{Action: "step", ID: "r01", Username: "u/User01", Password: "pw"})
		if resp.Status != "challenge" || resp.Accounts[0].Username != "User01" {
			t.Fatalf("expected challenge with stored username, got %+v", resp)
		}
		ctrl1.close()

		// Post-restart: new controller receives exact node.rs payload {"action":"resume"}.
		harvestBackend := &fakeRedditBackend{
			harvestFn: func(_ context.Context, _ redditBrowserLoginOperation) (*redditBrowserLoginResult, error) {
				return validFakeRedditResult("r01"), nil
			},
		}
		ctrl2 := newRedditLoginBatchController(dir, harvestBackend, verify)
		ctrl2.now = func() time.Time { return now }
		var resumeMsg redditBatchMessage
		if err := json.Unmarshal([]byte(`{"action":"resume"}`), &resumeMsg); err != nil {
			t.Fatal(err)
		}
		resp = ctrl2.handle(context.Background(), resumeMsg)
		if resp.Status != "active" || resp.CurrentID != "r02" || resp.Accounts[0].State != redditBatchStateSuccess || harvestBackend.harvestCalls != 1 {
			t.Fatalf("restart resume did not harvest and advance: %+v harvestCalls=%d", resp, harvestBackend.harvestCalls)
		}
	})

	t.Run("restart_then_continue_harvests_stored_username", func(t *testing.T) {
		dir := setupRedditLoginState(t)
		verify := func(_ context.Context, _ worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
			return worker.VerifiedRedditIdentity{ID: "t2_r01", Username: "User01"}, nil
		}
		ctrl1 := newRedditLoginBatchController(dir, &fakeRedditBackend{
			startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
				return &redditBrowserLoginResult{
					Challenge: &redditBrowserLoginChallenge{ID: "ch-r01", Method: "browser_challenge", ExpiresAt: now.Add(5 * time.Minute)},
				}, nil
			},
		}, verify)
		ctrl1.now = func() time.Time { return now }
		ctrl1.handle(context.Background(), redditBatchMessage{Action: "start", IDs: []string{"r01", "r02"}})
		ctrl1.handle(context.Background(), redditBatchMessage{Action: "step", ID: "r01", Username: "User01", Password: "pw"})
		ctrl1.close()

		// Post-restart: new controller receives exact node.rs continue payload (no username).
		harvestBackend := &fakeRedditBackend{
			harvestFn: func(_ context.Context, _ redditBrowserLoginOperation) (*redditBrowserLoginResult, error) {
				return validFakeRedditResult("r01"), nil
			},
		}
		ctrl2 := newRedditLoginBatchController(dir, harvestBackend, verify)
		ctrl2.now = func() time.Time { return now }
		var contMsg redditBatchMessage
		if err := json.Unmarshal([]byte(`{"action":"continue","id":"r01","challenge_id":"ch-r01","code":""}`), &contMsg); err != nil {
			t.Fatal(err)
		}
		resp := ctrl2.handle(context.Background(), contMsg)
		if resp.Status != "active" || resp.CurrentID != "r02" || resp.Accounts[0].State != redditBatchStateSuccess || harvestBackend.harvestCalls != 1 {
			t.Fatalf("restart continue did not harvest and advance: %+v harvestCalls=%d", resp, harvestBackend.harvestCalls)
		}
	})
}

func TestRedditBatchRejectsInvalidUsernamesAndClearsUsernameOnCancelAndFailure(t *testing.T) {
	dir := setupRedditLoginState(t)
	now := time.Now().UTC().Truncate(time.Second)

	backend := &fakeRedditBackend{
		startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			t.Fatal("backend Start should not be called for invalid Reddit username")
			return nil, nil
		},
		harvestFn: func(_ context.Context, _ redditBrowserLoginOperation) (*redditBrowserLoginResult, error) {
			t.Fatal("backend Harvest should not be called for invalid Reddit username")
			return nil, nil
		},
	}
	ctrl := newRedditLoginBatchController(dir, backend, nil)
	ctrl.now = func() time.Time { return now }
	ctrl.handle(context.Background(), redditBatchMessage{Action: "start", IDs: []string{"r01"}})

	for _, bad := range []string{"a b", "x@y.z", "user.name", "u/a b", "u/x@y.z"} {
		resp := ctrl.handle(context.Background(), redditBatchMessage{Action: "step", ID: "r01", Username: bad, Password: "pw"})
		if resp.Status != "error" || resp.Code != "invalid_input" {
			t.Fatalf("expected invalid_input for %q, got %+v", bad, resp)
		}
		resp = ctrl.handle(context.Background(), redditBatchMessage{Action: "harvest", ID: "r01", Username: bad})
		if resp.Status != "error" || resp.Code != "invalid_input" {
			t.Fatalf("expected invalid_input on harvest for %q, got %+v", bad, resp)
		}
	}
	if backend.startCalls != 0 || backend.harvestCalls != 0 {
		t.Fatalf("backend was called on invalid usernames: start=%d harvest=%d", backend.startCalls, backend.harvestCalls)
	}
	saved, ok, err := loadRedditBatchState(dir)
	if err != nil || !ok || saved.Accounts[0].Username != "" {
		t.Fatalf("invalid username leaked into batch state: %+v err=%v", saved, err)
	}

	// Challenge -> cancel clears Username and status after cancel passes projection rules.
	challengeBackend := &fakeRedditBackend{
		startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			return &redditBrowserLoginResult{
				Challenge: &redditBrowserLoginChallenge{ID: "ch-1", Method: "browser_challenge", ExpiresAt: now.Add(5 * time.Minute)},
			}, nil
		},
	}
	ctrl2 := newRedditLoginBatchController(dir, challengeBackend, nil)
	ctrl2.now = func() time.Time { return now }
	resp := ctrl2.handle(context.Background(), redditBatchMessage{Action: "step", ID: "r01", Username: "User01", Password: "pw"})
	if resp.Status != "challenge" || resp.Accounts[0].Username != "User01" {
		t.Fatalf("expected challenge with User01, got %+v", resp)
	}
	resp = ctrl2.handle(context.Background(), redditBatchMessage{Action: "cancel"})
	if resp.Status != "cancelled" || resp.Accounts[0].Username != "" {
		t.Fatalf("cancel did not clear Username: %+v", resp)
	}
	status := ctrl2.handle(context.Background(), redditBatchMessage{Action: "status"})
	if status.Status != "active" || status.Accounts[0].Username != "" {
		t.Fatalf("status after cancel did not pass projection rules: %+v", status)
	}
}
