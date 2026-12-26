package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/teslashibe/scarlett-node/internal/worker"
)

type fakeRedditBackend struct {
	startFn    func(context.Context, redditBrowserLoginRequest) (*redditBrowserLoginResult, error)
	harvestFn  func(context.Context, redditBrowserLoginOperation) (*redditBrowserLoginResult, error)
	continueFn func(context.Context, redditBrowserLoginOperation, string, string) (*redditBrowserLoginResult, error)
	cancelFn   func(context.Context, redditBrowserLoginOperation) error

	startCalls    int
	harvestCalls  int
	continueCalls int
	cancelCalls   int
	lastOp        redditBrowserLoginOperation
}

func (f *fakeRedditBackend) Start(ctx context.Context, r redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
	f.startCalls++
	f.lastOp = r.Operation
	if f.startFn != nil {
		return f.startFn(ctx, r)
	}
	return nil, errors.New("unexpected start")
}

func (f *fakeRedditBackend) Harvest(ctx context.Context, op redditBrowserLoginOperation) (*redditBrowserLoginResult, error) {
	f.harvestCalls++
	f.lastOp = op
	if f.harvestFn != nil {
		return f.harvestFn(ctx, op)
	}
	return nil, &redditBrowserLoginError{Kind: "login_failed"}
}

func (f *fakeRedditBackend) Continue(ctx context.Context, op redditBrowserLoginOperation, challengeID, code string) (*redditBrowserLoginResult, error) {
	f.continueCalls++
	f.lastOp = op
	if f.continueFn != nil {
		return f.continueFn(ctx, op, challengeID, code)
	}
	return nil, errors.New("unexpected continue")
}

func (f *fakeRedditBackend) Cancel(ctx context.Context, op redditBrowserLoginOperation) error {
	f.cancelCalls++
	if f.cancelFn != nil {
		return f.cancelFn(ctx, op)
	}
	return nil
}

func validFakeRedditResult(suffix string) *redditBrowserLoginResult {
	return &redditBrowserLoginResult{
		Session: &redditBrowserLoginSession{
			TokenV2:       "tok-" + suffix,
			RedditSession: "sess-" + suffix,
			CSRFToken:     "csrf-" + suffix,
			Cookies: map[string]string{
				"token_v2":       "tok-" + suffix,
				"reddit_session": "sess-" + suffix,
				"csrf_token":     "csrf-" + suffix,
			},
			UserAgent: "Mozilla/5.0 TestChrome",
		},
	}
}

func setupRedditLoginState(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("SCARLETT_STATE_DIR", dir)
	t.Setenv("SCARLETT_ACCOUNTS_FILE", filepath.Join(dir, "accounts.json"))
	// The password sign-in goes through the route book: give each rNN its own
	// numbered Webshare session (r01 -> 201, r02 -> 202).
	for _, s := range []string{"X", "REDDIT", "WEB"} {
		t.Setenv("SCARLETT_"+s+"_EGRESS_PROXY", "")
		t.Setenv("SCARLETT_"+s+"_EGRESS_PROXY_SECOND", "")
	}
	if err := prepareStateDir(dir); err != nil {
		t.Fatal(err)
	}
	setBrowserRoute(t, dir, browserRoute)
	return dir
}

func TestRedditLoginSuccessVerifiesProxyAndRegistersPrivateSession(t *testing.T) {
	dir := setupRedditLoginState(t)
	stickyProxy := browserRoute

	backend := &fakeRedditBackend{
		startFn: func(_ context.Context, r redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			if r.Operation.ProxyURL == "" || r.Operation.ProfileKey != redditProfileKey(dir, "r01") {
				t.Fatalf("missing proxy or profile key: %+v", r.Operation)
			}
			if r.Operation.Budget.MaxSolverAttempts != 0 {
				t.Fatalf("CapSolver/solver attempts must be 0, got %d", r.Operation.Budget.MaxSolverAttempts)
			}
			return validFakeRedditResult("r01"), nil
		},
	}
	verifiedProxy := ""
	verify := func(_ context.Context, s worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		verifiedProxy = s.Proxy
		return worker.VerifiedRedditIdentity{ID: "t2_r01", Username: "RedditUser01"}, nil
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- redditLoginCommandWithBackend(inR, outW, backend, verify)
		_ = outW.Close()
	}()
	if _, err := io.WriteString(inW, `{"action":"start","id":"r01","username":"RedditUser01","password":"super-secret-password"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(outR).ReadString('\n')
	_ = inW.Close()
	if err != nil {
		t.Fatalf("read login response failed: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("redditLoginCommand failed: %v", err)
	}
	if strings.Contains(line, "super-secret-password") || strings.Contains(line, "tok-r01") || strings.Contains(line, "fixturesecret") {
		t.Fatalf("sensitive material leaked in output: %s", line)
	}
	var st redditLoginStatus
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &st); err != nil || st.Status != "updated" || st.ID != "r01" || st.Username != "RedditUser01" {
		t.Fatalf("unexpected status: %s (err=%v)", line, err)
	}
	if verifiedProxy != stickyProxy {
		t.Fatalf("expected verification through sticky proxy %q, got %q", stickyProxy, verifiedProxy)
	}
	reg, err := loadAccounts(accountFilePath(dir))
	if err != nil || len(reg.Accounts) != 1 || reg.Accounts[0].Service != "reddit_read" || reg.Accounts[0].Concurrency != 1 {
		t.Fatalf("unexpected registry: %+v err=%v", reg, err)
	}
	info, err := os.Stat(reg.Accounts[0].Path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("session file permissions not 0600: %v %v", info, err)
	}
	// A default route is verified through but not saved as an override, so
	// reads follow later route changes as the window sign-in's do.
	saved, err := worker.ReadRedditSession(reg.Accounts[0].Path)
	if err != nil || saved.Proxy != "" {
		t.Fatalf("new login saved its default route as an override: %v", err)
	}
}

func TestRedditLoginChallengeContinuationAndHarvestInSameProfile(t *testing.T) {
	dir := setupRedditLoginState(t)
	now := time.Now().UTC().Truncate(time.Second)
	var startProfile, continueProfile string
	backend := &fakeRedditBackend{
		startFn: func(_ context.Context, r redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			startProfile = r.Operation.ProfileKey
			return &redditBrowserLoginResult{
				Challenge: &redditBrowserLoginChallenge{
					ID:        "ch-123",
					Method:    "browser_challenge",
					ExpiresAt: now.Add(5 * time.Minute),
				},
			}, nil
		},
		continueFn: func(_ context.Context, op redditBrowserLoginOperation, challengeID, code string) (*redditBrowserLoginResult, error) {
			continueProfile = op.ProfileKey
			if challengeID != "ch-123" {
				t.Fatalf("unexpected challengeID %q", challengeID)
			}
			return validFakeRedditResult("r02"), nil
		},
	}
	op := newRedditLoginOperation(dir, backend)
	op.now = func() time.Time { return now }
	op.verify = func(_ context.Context, _ worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		return worker.VerifiedRedditIdentity{ID: "t2_r02", Username: "RedditUser02"}, nil
	}

	st := op.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r02", Username: "RedditUser02", Password: "pw"})
	if st.Status != "pending" || st.ChallengeID != "ch-123" || st.Method != "browser_challenge" {
		t.Fatalf("expected pending challenge, got %+v", st)
	}
	// Empty code is allowed for interactive browser CAPTCHA continuation.
	st = op.handle(context.Background(), redditLoginMessage{Action: "continue", ID: "r02", ChallengeID: "ch-123"})
	if st.Status != "updated" || st.ID != "r02" {
		t.Fatalf("expected updated after challenge continue, got %+v", st)
	}
	if startProfile == "" || startProfile != continueProfile {
		t.Fatalf("challenge continuation did not reuse profile: %q vs %q", startProfile, continueProfile)
	}
}

func TestRedditLoginRejectsMissingCookiesWrongIdentityDuplicateBrowserClosedAndCancel(t *testing.T) {
	dir := setupRedditLoginState(t)
	// Pre-register r01 so we can verify existing-session preservation across all failure modes.
	seedBackend := &fakeRedditBackend{
		startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			return validFakeRedditResult("r01"), nil
		},
	}
	seedOp := newRedditLoginOperation(dir, seedBackend)
	seedOp.verify = func(_ context.Context, _ worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		return worker.VerifiedRedditIdentity{ID: "t2_r01", Username: "ExistingUser"}, nil
	}
	if st := seedOp.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r01", Username: "ExistingUser", Password: "pw"}); st.Status != "updated" {
		t.Fatalf("seed r01 failed: %+v", st)
	}
	reg, _ := loadAccounts(accountFilePath(dir))
	r01Path := reg.Accounts[0].Path
	r01Before, _ := readLocalFile(r01Path, 65536)

	// 1. Missing csrf_token rejected.
	missingCSRF := &fakeRedditBackend{
		startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			r := validFakeRedditResult("r02")
			r.Session.CSRFToken = ""
			delete(r.Session.Cookies, "csrf_token")
			return r, nil
		},
	}
	op := newRedditLoginOperation(dir, missingCSRF)
	op.verify = seedOp.verify
	if st := op.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r02", Username: "OtherUser", Password: "pw"}); st.Status != "error" || st.Code != "verification_failed" {
		t.Fatalf("missing csrf_token not rejected: %+v", st)
	}

	// 2. Wrong identity (username mismatch) rejected.
	wrongID := &fakeRedditBackend{
		startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			return validFakeRedditResult("r02"), nil
		},
	}
	op = newRedditLoginOperation(dir, wrongID)
	op.verify = func(_ context.Context, _ worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		return worker.VerifiedRedditIdentity{ID: "t2_other", Username: "ActualOther"}, nil
	}
	if st := op.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r02", Username: "ExpectedUser", Password: "pw"}); st.Status != "error" || st.Code != "identity_mismatch" {
		t.Fatalf("wrong identity not rejected: %+v", st)
	}

	// 3. Duplicate identity rejected without altering r01.
	dupBackend := &fakeRedditBackend{
		startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			return validFakeRedditResult("rdup"), nil
		},
	}
	op = newRedditLoginOperation(dir, dupBackend)
	op.verify = func(_ context.Context, _ worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		return worker.VerifiedRedditIdentity{ID: "t2_r01", Username: "ExistingUser"}, nil
	}
	if st := op.handle(context.Background(), redditLoginMessage{Action: "start", ID: "rdup", Username: "ExistingUser", Password: "pw"}); st.Status != "error" || st.Code != "duplicate_account" {
		t.Fatalf("duplicate identity not rejected: %+v", st)
	}

	// 4. Browser closure during challenge continuation preserves existing r01 on reconnect.
	now := time.Now()
	closedBackend := &fakeRedditBackend{
		startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			return &redditBrowserLoginResult{
				Challenge: &redditBrowserLoginChallenge{ID: "ch-close", Method: "browser_challenge", ExpiresAt: now.Add(5 * time.Minute)},
			}, nil
		},
		continueFn: func(_ context.Context, _ redditBrowserLoginOperation, _, _ string) (*redditBrowserLoginResult, error) {
			return nil, &redditBrowserLoginError{Kind: "browser_closed"}
		},
	}
	op = newRedditLoginOperation(dir, closedBackend)
	op.now = func() time.Time { return now }
	op.verify = seedOp.verify
	st := op.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r01", Reconnect: true, Username: "ExistingUser", Password: "pw"})
	if st.Status != "pending" {
		t.Fatalf("expected pending, got %+v", st)
	}
	st = op.handle(context.Background(), redditLoginMessage{Action: "continue", ID: "r01", ChallengeID: "ch-close"})
	if st.Status != "error" || st.Code != "browser_closed" {
		t.Fatalf("expected browser_closed error, got %+v", st)
	}

	// 5. Cancellation disposes active hold and preserves r01.
	cancelBackend := &fakeRedditBackend{
		startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			return &redditBrowserLoginResult{
				Challenge: &redditBrowserLoginChallenge{ID: "ch-cancel", Method: "browser_challenge", ExpiresAt: now.Add(5 * time.Minute)},
			}, nil
		},
	}
	op = newRedditLoginOperation(dir, cancelBackend)
	op.now = func() time.Time { return now }
	op.verify = seedOp.verify
	if st := op.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r01", Reconnect: true, Username: "ExistingUser", Password: "pw"}); st.Status != "pending" {
		t.Fatalf("expected pending, got %+v", st)
	}
	if st := op.handle(context.Background(), redditLoginMessage{Action: "cancel", ID: "r01"}); st.Status != "cancelled" || cancelBackend.cancelCalls != 1 {
		t.Fatalf("expected cancelled with backend Cancel call, got %+v calls=%d", st, cancelBackend.cancelCalls)
	}

	// Verify existing r01 session is completely untouched.
	r01After, _ := readLocalFile(r01Path, 65536)
	if !bytes.Equal(r01Before, r01After) {
		t.Fatal("existing r01 session was modified after failed/cancelled attempts")
	}
}

func TestRedditLoginPipeCloseMidRequestCancelsAndDisposesBrowser(t *testing.T) {
	dir := setupRedditLoginState(t)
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
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- redditLoginCommandWithBackend(inR, &out, backend, nil)
	}()
	if _, err := io.WriteString(inW, `{"action":"start","id":"r01","username":"RedditUser01","password":"pw"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("backend Start was not entered")
	}
	// Close stdin mid-request: must cancel ctx and dispose browser hold.
	_ = inW.Close()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("closing stdin pipe mid-request did not cancel in-flight login")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("redditLoginCommand returned unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("redditLoginCommand did not exit after stdin close")
	}
	if backend.cancelCalls < 1 {
		t.Fatalf("expected browser hold Cancel on mid-request EOF, got %d", backend.cancelCalls)
	}
	// Lock must be released after exit.
	op := newRedditLoginOperation(dir, &fakeRedditBackend{
		startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			return validFakeRedditResult("r01"), nil
		},
	})
	op.verify = func(_ context.Context, _ worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		return worker.VerifiedRedditIdentity{ID: "t2_r01", Username: "RedditUser01"}, nil
	}
	if st := op.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r01", Username: "RedditUser01", Password: "pw"}); st.Status != "updated" {
		t.Fatalf("lock was not released after mid-request EOF: %+v", st)
	}
}

func TestRedditLoginSingleLockBlocksSecondAccountAndBatch(t *testing.T) {
	dir := setupRedditLoginState(t)
	now := time.Now().UTC().Truncate(time.Second)
	backend1 := &fakeRedditBackend{
		startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			return &redditBrowserLoginResult{
				Challenge: &redditBrowserLoginChallenge{ID: "ch-lock", Method: "browser_challenge", ExpiresAt: now.Add(5 * time.Minute)},
			}, nil
		},
	}
	op1 := newRedditLoginOperation(dir, backend1)
	op1.now = func() time.Time { return now }
	defer op1.close()
	if st := op1.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r01", Username: "User01", Password: "pw"}); st.Status != "pending" {
		t.Fatalf("expected r01 pending, got %+v", st)
	}
	// Second single login for a different account ID must be rejected as login_busy.
	op2 := newRedditLoginOperation(dir, &fakeRedditBackend{})
	if st := op2.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r02", Username: "User02", Password: "pw"}); st.Status != "error" || st.Code != "login_busy" {
		t.Fatalf("expected login_busy for second single Reddit login, got %+v", st)
	}
	// Batch step for a different account ID must also be rejected as login_busy.
	ctrl := newRedditLoginBatchController(dir, &fakeRedditBackend{}, nil)
	ctrl.handle(context.Background(), redditBatchMessage{Action: "start", IDs: []string{"r02"}})
	resp := ctrl.handle(context.Background(), redditBatchMessage{Action: "step", ID: "r02", Username: "User02", Password: "pw"})
	if resp.Code != "login_busy" {
		t.Fatalf("expected login_busy for batch step while single login holds lock, got %+v", resp)
	}
}

func TestRedditLoginPrecheckMismatchedHarvestFallsThroughToPasswordLogin(t *testing.T) {
	dir := setupRedditLoginState(t)
	backend := &fakeRedditBackend{
		harvestFn: func(_ context.Context, _ redditBrowserLoginOperation) (*redditBrowserLoginResult, error) {
			return validFakeRedditResult("wrong"), nil
		},
		startFn: func(_ context.Context, r redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			if r.Username != "ExpectedUser" || r.Password != "pw" {
				t.Fatalf("unexpected Start credentials: %+v", r)
			}
			return validFakeRedditResult("expected"), nil
		},
	}
	op := newRedditLoginOperation(dir, backend)
	op.verify = func(_ context.Context, s worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		if s.Token == "tok-wrong" {
			return worker.VerifiedRedditIdentity{ID: "t2_wrong", Username: "WrongUser"}, nil
		}
		return worker.VerifiedRedditIdentity{ID: "t2_expected", Username: "ExpectedUser"}, nil
	}
	st := op.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r05", Username: "ExpectedUser", Password: "pw"})
	if st.Status != "updated" || st.ID != "r05" || st.Username != "ExpectedUser" {
		t.Fatalf("expected fallthrough to password login, got %+v", st)
	}
	if backend.harvestCalls != 1 || backend.startCalls != 1 {
		t.Fatalf("expected 1 harvest precheck + 1 Start call, got harvest=%d start=%d", backend.harvestCalls, backend.startCalls)
	}
}

func TestRedditLoginRejectsEmptyNormalizedUsernamesInSingleBatchAndHarvest(t *testing.T) {
	dir := setupRedditLoginState(t)
	now := time.Now().UTC().Truncate(time.Second)

	for _, raw := range []string{"u/", "/u/", "U/", " u/ "} {
		backend := &fakeRedditBackend{
			harvestFn: func(_ context.Context, _ redditBrowserLoginOperation) (*redditBrowserLoginResult, error) {
				t.Fatalf("harvest should not be called for empty normalized username %q", raw)
				return nil, nil
			},
			startFn: func(_ context.Context, _ redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
				t.Fatalf("start should not be called for empty normalized username %q", raw)
				return nil, nil
			},
		}
		op := newRedditLoginOperation(dir, backend)
		op.verify = func(_ context.Context, _ worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
			return worker.VerifiedRedditIdentity{ID: "t2_any", Username: "AnyUser"}, nil
		}
		if st := op.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r10", Username: raw, Password: "pw"}); st.Status != "error" || st.Code != "invalid_input" {
			t.Fatalf("single start accepted %q: %+v", raw, st)
		}
		if st := op.handle(context.Background(), redditLoginMessage{Action: "harvest", ID: "r10", Username: raw}); st.Status != "error" || st.Code != "invalid_input" {
			t.Fatalf("single harvest accepted %q: %+v", raw, st)
		}
		op.request.Username = raw
		if op.harvestMatchesExpected(context.Background(), validFakeRedditResult("any").Session) {
			t.Fatalf("harvestMatchesExpected returned true for empty normalized username %q", raw)
		}
		ctrl := newRedditLoginBatchController(dir, backend, op.verify)
		ctrl.now = func() time.Time { return now }
		ctrl.handle(context.Background(), redditBatchMessage{Action: "start", IDs: []string{"r10"}})
		if resp := ctrl.handle(context.Background(), redditBatchMessage{Action: "step", ID: "r10", Username: raw, Password: "pw"}); resp.Status != "error" || resp.Code != "invalid_input" {
			t.Fatalf("batch step accepted %q: %+v", raw, resp)
		}
	}

	// Batch resume/continue after restart on a challenge account with NO stored
	// username must never harvest: resume resets to pending with no error so the
	// step form shows, and continue resets to pending with restart_login.
	challengeState := redditLoginBatchState{
		Version:   1,
		IDs:       []string{"r11"},
		Accounts:  []redditBatchAccount{{ID: "r11", State: redditBatchStateChallenge, ChallengeID: "ch-1"}},
		CurrentID: "r11",
		UpdatedAt: now,
	}
	if err := saveRedditBatchState(dir, challengeState); err != nil {
		t.Fatal(err)
	}
	backend := &fakeRedditBackend{
		harvestFn: func(_ context.Context, _ redditBrowserLoginOperation) (*redditBrowserLoginResult, error) {
			t.Fatal("batch resume/continue should not harvest without a non-empty expected username")
			return nil, nil
		},
	}
	ctrl := newRedditLoginBatchController(dir, backend, nil)
	for _, raw := range []string{"", "u/", "/u/", "U/", " u/ "} {
		if err := saveRedditBatchState(dir, challengeState); err != nil {
			t.Fatal(err)
		}
		resp := ctrl.handle(context.Background(), redditBatchMessage{Action: "resume", Username: raw})
		if resp.Status != "active" || resp.Code != "" || resp.CurrentID != "r11" || len(resp.Accounts) != 1 || resp.Accounts[0].State != redditBatchStatePending {
			t.Fatalf("batch resume without stored username failed for %q: %+v", raw, resp)
		}
		if err := saveRedditBatchState(dir, challengeState); err != nil {
			t.Fatal(err)
		}
		resp = ctrl.handle(context.Background(), redditBatchMessage{Action: "continue", ID: "r11", ChallengeID: "ch-1", Username: raw})
		if resp.Status != "active" || resp.Code != "restart_login" || resp.CurrentID != "r11" || len(resp.Accounts) != 1 || resp.Accounts[0].State != redditBatchStatePending {
			t.Fatalf("batch continue without stored username failed for %q: %+v", raw, resp)
		}
	}
}

// The password sign-in uses the same route book as the window sign-in: no
// route or a route another account holds refuses a new login before any
// browser starts, and a reconnect keeps the saved session's exact override.
func TestRedditPasswordLoginRefusesUnavailableAndConflictingRoutes(t *testing.T) {
	dir := connectionsFixture(t)
	refused := &fakeRedditBackend{}
	start := func(id, user string, reconnect bool, backend *fakeRedditBackend) redditLoginStatus {
		op := newRedditLoginOperation(dir, backend)
		op.skipPrecheck = true
		op.verify = syntheticRedditCLIIdentity
		return op.handle(context.Background(), redditLoginMessage{Action: "start", ID: id, Reconnect: reconnect, Username: user, Password: "pw"})
	}
	if st := start("r01", "Annual-Monitor6423", false, refused); st.Status != "error" || st.Code != "route_unavailable" {
		t.Fatalf("no route: %+v", st)
	}

	const own = "socks5://fixture-us-201:pass@p.webshare.io:1080"
	raw := strings.Replace(redditCredential("first"), "socks5://user:pass@p.webshare.io:1080", own, 1)
	if err := fixtureRedditAccountsCommand([]string{"connect", "reddit_read", "r01", "1"}, strings.NewReader(raw), io.Discard); err != nil {
		t.Fatal(err)
	}
	// r02's numbered session (200 + 1) is r01's saved override.
	setBrowserRoute(t, dir, strings.Replace(own, "201", "200", 1))
	if st := start("r02", "OtherUser", false, refused); st.Status != "error" || st.Code != "route_conflict" {
		t.Fatalf("conflicting route: %+v", st)
	}
	if refused.startCalls != 0 || refused.harvestCalls != 0 {
		t.Fatal("a refused route reached the browser")
	}

	verified := ""
	renew := &fakeRedditBackend{startFn: func(_ context.Context, r redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
		if !strings.HasPrefix(r.Operation.ProxyURL, "http://127.0.0.1:") {
			t.Errorf("reconnect not routed through the saved override")
		}
		return validFakeRedditResult("renewed"), nil
	}}
	op := newRedditLoginOperation(dir, renew)
	op.skipPrecheck = true
	op.verify = func(ctx context.Context, s worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		verified = s.Proxy
		return syntheticRedditCLIIdentity(ctx, s)
	}
	st := op.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r01", Reconnect: true, Username: "Annual-Monitor6423", Password: "pw"})
	if st.Status != "updated" || renew.startCalls != 1 || verified != own {
		t.Fatalf("reconnect did not keep the exact override: %+v", st)
	}
	reg, err := loadAccounts(accountFilePath(dir))
	if err != nil || len(reg.Accounts) != 1 {
		t.Fatal("registry changed")
	}
	saved, err := worker.ReadRedditSession(reg.Accounts[0].Path)
	if err != nil || saved.Proxy != own {
		t.Fatal("reconnect lost the saved override")
	}
}

// A new password sign-in with every Reddit slot taken says full, as the
// window sign-in does, before any browser starts.
func TestRedditPasswordLoginRefusesANewAccountWhenFull(t *testing.T) {
	dir := setupRedditLoginState(t)
	reg := accountFile{Version: 1, Accounts: []providerAccount{}}
	for i := 1; i <= maxAccountsForService("reddit_read"); i++ {
		id := fmt.Sprintf("r%02d", i)
		reg.Accounts = append(reg.Accounts, providerAccount{ID: id, Service: "reddit_read", Path: filepath.Join(dir, "accounts", "reddit_read-"+id, "session.json"), Concurrency: 1})
	}
	raw, err := json.Marshal(reg)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeLocalFile(filepath.Dir(accountFilePath(dir)), filepath.Base(accountFilePath(dir)), raw); err != nil {
		t.Fatal(err)
	}
	if _, code := redditTarget(dir, "r101", false); code != "full" {
		t.Fatalf("window sign-in route check = %q, want full", code)
	}
	backend := &fakeRedditBackend{}
	op := newRedditLoginOperation(dir, backend)
	op.skipPrecheck = true
	op.verify = syntheticRedditCLIIdentity
	st := op.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r101", Username: "FixtureUser", Password: "pw"})
	if st.Status != "error" || st.Code != "full" {
		t.Fatalf("full registry: %+v", st)
	}
	if backend.startCalls != 0 || backend.harvestCalls != 0 {
		t.Fatal("a full registry reached the browser")
	}
	// An ID already in the registry is not a new account: it stays invalid_input.
	st = newRedditLoginOperation(dir, backend).handle(context.Background(), redditLoginMessage{Action: "start", ID: "r05", Username: "FixtureUser", Password: "pw"})
	if st.Status != "error" || st.Code != "invalid_input" {
		t.Fatalf("existing ID without reconnect: %+v", st)
	}
}

// The window and password sign-ins share one lock, so two browsers never
// drive Reddit sign-in on this node at once.
func TestRedditWindowAndPasswordSignInShareOneLock(t *testing.T) {
	dir := connectionsFixture(t)
	setBrowserRoute(t, dir, browserRoute)
	if err := prepareStateDir(dir); err != nil {
		t.Fatal(err)
	}
	held := &fakeRedditBackend{startFn: func(context.Context, redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
		return &redditBrowserLoginResult{Challenge: &redditBrowserLoginChallenge{ID: "c1", Method: "totp", ExpiresAt: time.Now().Add(time.Minute)}}, nil
	}}
	op := newRedditLoginOperation(dir, held)
	op.skipPrecheck = true
	if st := op.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r01", Username: "Annual-Monitor6423", Password: "pw"}); st.Status != "pending" {
		t.Fatalf("expected a pending password sign-in: %+v", st)
	}
	defer op.close()
	var out bytes.Buffer
	in := strings.NewReader(`{"action":"start","id":"r02"}` + "\n")
	if err := runRedditLogin(dir, in, &out, func(context.Context, string) (redditWindow, error) {
		t.Error("window opened during a password sign-in")
		return &redditTestWindow{}, nil
	}, syntheticRedditCLIIdentity); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"login_busy"`) {
		t.Fatalf("window sign-in not refused: %s", out.String())
	}
}

// A sign-in process killed while it drives the browser can't leave
// reddit-login.lock held: the lock is the kernel's (flock, LockFileEx) and goes
// with the process, so the next password sign-in starts.
func TestRedditSignInKilledPartwayLeavesNoLockHeld(t *testing.T) {
	if dir := os.Getenv("SN_TEST_REDDIT_KILLED_SIGN_IN"); dir != "" {
		backend := &fakeRedditBackend{startFn: func(context.Context, redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
			fmt.Println("holding")
			select {}
		}}
		op := newRedditLoginOperation(dir, backend)
		op.skipPrecheck = true
		op.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r01", Username: "User01", Password: "pw"})
		t.Fatal("the held sign-in returned")
	}
	dir := setupRedditLoginState(t)
	child := exec.Command(os.Args[0], "-test.run=^TestRedditSignInKilledPartwayLeavesNoLockHeld$", "-test.count=1", "-test.timeout=2m")
	child.Env = append(os.Environ(), "SN_TEST_REDDIT_KILLED_SIGN_IN="+dir)
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	}()
	ready := make(chan bool, 1)
	go func() {
		scanner := bufio.NewScanner(out)
		for scanner.Scan() {
			if scanner.Text() == "holding" {
				ready <- true
				return
			}
		}
		ready <- false
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("the child sign-in exited before it held the lock")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the child sign-in never reached the browser")
	}
	busy := newRedditLoginOperation(dir, &fakeRedditBackend{})
	busy.skipPrecheck = true
	if st := busy.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r02", Username: "User02", Password: "pw"}); st.Code != "login_busy" {
		t.Fatalf("the child doesn't hold reddit-login.lock: %+v", st)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait()
	// The killed account itself signs in again.
	now := time.Now().UTC()
	next := newRedditLoginOperation(dir, &fakeRedditBackend{startFn: func(context.Context, redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
		return &redditBrowserLoginResult{Challenge: &redditBrowserLoginChallenge{ID: "c2", Method: "totp", ExpiresAt: now.Add(time.Minute)}}, nil
	}})
	next.skipPrecheck = true
	defer next.close()
	if st := next.handle(context.Background(), redditLoginMessage{Action: "start", ID: "r01", Username: "User01", Password: "pw"}); st.Status != "pending" {
		t.Fatalf("a sign-in after the killed one didn't start: %+v", st)
	}
}
