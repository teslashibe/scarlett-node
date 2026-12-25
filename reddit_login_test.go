package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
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
	return dir
}

func TestRedditLoginSuccessVerifiesProxyAndRegistersPrivateSession(t *testing.T) {
	dir := setupRedditLoginState(t)
	stickyProxy := "http://user-1:secretpass@127.0.0.1:18080"
	t.Setenv("SCARLETT_REDDIT_EGRESS_PROXY", stickyProxy)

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

	var out bytes.Buffer
	in := strings.NewReader(`{"action":"start","id":"r01","username":"RedditUser01","password":"super-secret-password"}` + "\n")
	if err := redditLoginCommandWithBackend(in, &out, backend, verify); err != nil {
		t.Fatalf("redditLoginCommand failed: %v", err)
	}
	if strings.Contains(out.String(), "super-secret-password") || strings.Contains(out.String(), "tok-r01") || strings.Contains(out.String(), "secretpass") {
		t.Fatalf("sensitive material leaked in output: %s", out.String())
	}
	var st redditLoginStatus
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &st); err != nil || st.Status != "updated" || st.ID != "r01" || st.Username != "RedditUser01" {
		t.Fatalf("unexpected status: %s (err=%v)", out.String(), err)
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
