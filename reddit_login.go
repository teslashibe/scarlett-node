package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/localfs"
	"github.com/teslashibe/scarlett-node/internal/worker"
	"github.com/teslashibe/scarlett-node/internal/xloginruntime"
	"golang.org/x/term"
)

// Only this process owns Reddit browser login operations and credentials.
// JSON responses are fixed safe projections; no cookies, tokens, passwords or
// proxy URLs are ever written to output or logs.
type redditLoginMessage struct {
	Action      string `json:"action"`
	ID          string `json:"id"`
	Reconnect   bool   `json:"reconnect,omitempty"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
	Code        string `json:"code,omitempty"`
	ChallengeID string `json:"challenge_id,omitempty"`
}

func (redditLoginMessage) String() string     { return "reddit login request [redacted]" }
func (m redditLoginMessage) GoString() string { return m.String() }

type redditLoginStatus struct {
	Status      string    `json:"status"`
	ID          string    `json:"id,omitempty"`
	Username    string    `json:"username,omitempty"`
	Code        string    `json:"code,omitempty"`
	ChallengeID string    `json:"challenge_id,omitempty"`
	Method      string    `json:"method,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	RetryAfter  int       `json:"retry_after,omitempty"`
}

type redditBrowserLoginBudget struct {
	DeadlineAt            time.Time
	MaxBrowserAttempts    int
	MaxCredentialAttempts int
	MaxSolverAttempts     int
}

type redditBrowserLoginOperation struct {
	ProfileKey     string
	OperationOwner string
	ConnectionID   string
	Generation     string
	Revision       string
	RecoveryClaim  string
	ProxyURL       string
	ProxyLease     string
	Budget         redditBrowserLoginBudget
}

type redditBrowserLoginRequest struct {
	Username  string
	Password  string
	Operation redditBrowserLoginOperation
}

type redditBrowserLoginChallenge struct {
	ID        string
	Method    string
	ExpiresAt time.Time
}

type redditBrowserLoginSession struct {
	TokenV2       string
	RedditSession string
	CSRFToken     string
	Cookies       map[string]string
	UserAgent     string
}

type redditBrowserLoginResult struct {
	Session   *redditBrowserLoginSession
	Challenge *redditBrowserLoginChallenge
}

type redditBrowserLoginError struct {
	Kind       string
	RetryAfter time.Duration
}

func (e *redditBrowserLoginError) Error() string { return "reddit browser login: " + e.Kind }

type redditLoginBackend interface {
	Start(context.Context, redditBrowserLoginRequest) (*redditBrowserLoginResult, error)
	Harvest(context.Context, redditBrowserLoginOperation) (*redditBrowserLoginResult, error)
	Continue(context.Context, redditBrowserLoginOperation, string, string) (*redditBrowserLoginResult, error)
	Cancel(context.Context, redditBrowserLoginOperation) error
}

type lazyRedditLoginBackend struct {
	runtime  *xloginruntime.Manager
	endpoint xloginruntime.Endpoint
	client   *http.Client
}

func (b *lazyRedditLoginBackend) ready(ctx context.Context) (xloginruntime.Endpoint, *http.Client, error) {
	if b.endpoint.URL != "" && b.client != nil {
		return b.endpoint, b.client, nil
	}
	ep, err := xLoginEndpoint(ctx, b.runtime)
	if err != nil {
		if ctx.Err() != nil {
			return xloginruntime.Endpoint{}, nil, ctx.Err()
		}
		return xloginruntime.Endpoint{}, nil, &redditBrowserLoginError{Kind: "service"}
	}
	b.endpoint = ep
	b.client = newXLoginRPCClient()
	return b.endpoint, b.client, nil
}

func (b *lazyRedditLoginBackend) doLogin(ctx context.Context, payload map[string]any) (*redditBrowserLoginResult, error) {
	ep, client, err := b.ready(ctx)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, &redditBrowserLoginError{Kind: "invalid_request"}
	}
	defer clear(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(ep.URL, "/")+"/v1/login/bounded", bytes.NewReader(body))
	if err != nil {
		return nil, &redditBrowserLoginError{Kind: "transport"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+ep.Bearer)
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &redditBrowserLoginError{Kind: "transport"}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	defer clear(raw)
	if err != nil {
		return nil, &redditBrowserLoginError{Kind: "transport"}
	}
	var envelope struct {
		OK    bool `json:"ok"`
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
		Data *struct {
			OK          bool              `json:"ok"`
			FailureType string            `json:"failureType"`
			RetryAfter  int               `json:"retryAfter"`
			Cookies     map[string]string `json:"cookies"`
			Session     struct {
				TokenV2       string `json:"token_v2"`
				RedditSession string `json:"reddit_session"`
				CSRFToken     string `json:"csrf_token"`
				UserAgent     string `json:"user_agent"`
			} `json:"session"`
			Challenge *struct {
				ID        string `json:"challenge_id"`
				Method    string `json:"method"`
				ExpiresAt string `json:"expires_at"`
			} `json:"challenge"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return nil, &redditBrowserLoginError{Kind: "service"}
	}
	if envelope.Error != nil {
		switch envelope.Error.Code {
		case "challenge_not_found", "challenge_expired":
			return nil, &redditBrowserLoginError{Kind: "browser_closed"}
		case "owner_mismatch":
			return nil, &redditBrowserLoginError{Kind: "owner_mismatch"}
		case "queue_full", "queue_timeout":
			return nil, &redditBrowserLoginError{Kind: "rate_limited", RetryAfter: 30 * time.Second}
		default:
			return nil, &redditBrowserLoginError{Kind: "login_failed"}
		}
	}
	if envelope.Data == nil {
		return nil, &redditBrowserLoginError{Kind: "service"}
	}
	d := envelope.Data
	if d.Challenge != nil && d.Challenge.ID != "" {
		exp, _ := time.Parse(time.RFC3339, d.Challenge.ExpiresAt)
		return &redditBrowserLoginResult{
			Challenge: &redditBrowserLoginChallenge{
				ID:        d.Challenge.ID,
				Method:    d.Challenge.Method,
				ExpiresAt: exp,
			},
		}, nil
	}
	if !d.OK {
		if d.FailureType == "rate_limited" {
			return nil, &redditBrowserLoginError{Kind: "rate_limited", RetryAfter: time.Duration(d.RetryAfter) * time.Second}
		}
		return nil, &redditBrowserLoginError{Kind: "login_failed"}
	}
	cookies := map[string]string{}
	for k, v := range d.Cookies {
		if k != "" && v != "" {
			cookies[k] = v
		}
	}
	tokenV2 := d.Session.TokenV2
	if tokenV2 == "" {
		tokenV2 = cookies["token_v2"]
	}
	redditSession := d.Session.RedditSession
	if redditSession == "" {
		redditSession = cookies["reddit_session"]
	}
	csrfToken := d.Session.CSRFToken
	if csrfToken == "" {
		csrfToken = cookies["csrf_token"]
	}
	if tokenV2 != "" {
		cookies["token_v2"] = tokenV2
	}
	if redditSession != "" {
		cookies["reddit_session"] = redditSession
	}
	if csrfToken != "" {
		cookies["csrf_token"] = csrfToken
	}
	return &redditBrowserLoginResult{
		Session: &redditBrowserLoginSession{
			TokenV2:       tokenV2,
			RedditSession: redditSession,
			CSRFToken:     csrfToken,
			Cookies:       cookies,
			UserAgent:     d.Session.UserAgent,
		},
	}, nil
}

func redditOperationPayload(op redditBrowserLoginOperation) map[string]any {
	payload := map[string]any{
		"platform":        "reddit",
		"profile_key":     op.ProfileKey,
		"operation_owner": op.OperationOwner,
		"connection_id":   op.ConnectionID,
		"generation":      op.Generation,
		"revision":        op.Revision,
		"recovery_claim":  op.RecoveryClaim,
		"budget": map[string]any{
			"deadline_at":             op.Budget.DeadlineAt.UTC().Format(time.RFC3339),
			"max_browser_attempts":    op.Budget.MaxBrowserAttempts,
			"max_credential_attempts": op.Budget.MaxCredentialAttempts,
			"max_solver_attempts":     op.Budget.MaxSolverAttempts,
		},
	}
	if op.ProxyURL != "" {
		payload["proxy_url"] = op.ProxyURL
		payload["proxy_lease"] = op.ProxyLease
	}
	return payload
}

func (b *lazyRedditLoginBackend) Start(ctx context.Context, r redditBrowserLoginRequest) (*redditBrowserLoginResult, error) {
	payload := redditOperationPayload(r.Operation)
	payload["username"] = r.Username
	payload["password"] = r.Password
	return b.doLogin(ctx, payload)
}

func (b *lazyRedditLoginBackend) Harvest(ctx context.Context, op redditBrowserLoginOperation) (*redditBrowserLoginResult, error) {
	payload := redditOperationPayload(op)
	return b.doLogin(ctx, payload)
}

func (b *lazyRedditLoginBackend) Continue(ctx context.Context, op redditBrowserLoginOperation, challengeID, code string) (*redditBrowserLoginResult, error) {
	payload := redditOperationPayload(op)
	payload["challenge_id"] = challengeID
	if code != "" {
		payload["verification_code"] = code
	}
	return b.doLogin(ctx, payload)
}

func (b *lazyRedditLoginBackend) Cancel(ctx context.Context, op redditBrowserLoginOperation) error {
	if b.endpoint.URL == "" || b.client == nil {
		return nil
	}
	payload := map[string]any{
		"platform":        "reddit",
		"profile_key":     op.ProfileKey,
		"operation_owner": op.OperationOwner,
		"connection_id":   op.ConnectionID,
		"generation":      op.Generation,
		"revision":        op.Revision,
		"recovery_claim":  op.RecoveryClaim,
		"proxy_url":       op.ProxyURL,
		"proxy_lease":     op.ProxyLease,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(b.endpoint.URL, "/")+"/v1/challenges/cancel", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+b.endpoint.Bearer)
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

type redditLoginOperation struct {
	dir          string
	backend      redditLoginBackend
	verify       redditSessionVerifier
	now          func() time.Time
	request      redditLoginMessage // Password/Code are never retained here.
	operation    redditBrowserLoginOperation
	pending      *redditBrowserLoginChallenge
	stickyProxy  string
	target       redditLoginTarget
	proxyCloser  io.Closer
	original     *providerAccount
	prior        []byte
	lock         *os.File
	skipPrecheck bool
}

func newRedditLoginOperation(dir string, backend redditLoginBackend) *redditLoginOperation {
	return &redditLoginOperation{
		dir:     dir,
		backend: backend,
		verify:  verifyRedditAccountSession,
		now:     time.Now,
	}
}

func redditProfileKey(dir, id string) string {
	hash := sha256.Sum256([]byte(dir + "\x00reddit\x00" + id))
	return hex.EncodeToString(hash[:])
}

func normalizeExpectedRedditUsername(username string) string {
	u := strings.TrimSpace(username)
	u = strings.TrimPrefix(u, "u/")
	u = strings.TrimPrefix(u, "U/")
	u = strings.TrimPrefix(u, "/u/")
	u = strings.TrimPrefix(u, "/U/")
	return strings.TrimSpace(u)
}

func validRedditUsername(name string) bool {
	if len(name) < 1 || len(name) > 32 {
		return false
	}
	for _, ch := range name {
		if ch != '_' && ch != '-' && !(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') && !(ch >= '0' && ch <= '9') {
			return false
		}
	}
	return true
}

func (o *redditLoginOperation) close() {
	if o.lock != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if o.operation.ProfileKey != "" {
			_ = o.backend.Cancel(ctx, o.operation)
		}
		cancel()
		_ = o.lock.Close()
		o.lock = nil
	}
	clear(o.prior)
	o.prior = nil
	if o.proxyCloser != nil {
		_ = o.proxyCloser.Close()
		o.proxyCloser = nil
	}
	o.stickyProxy = ""
	o.target = redditLoginTarget{}
	o.original = nil
	o.operation = redditBrowserLoginOperation{}
	o.pending = nil
}

func (o *redditLoginOperation) deadline() time.Time {
	deadline := o.operation.Budget.DeadlineAt
	if o.pending != nil && !o.pending.ExpiresAt.IsZero() && o.pending.ExpiresAt.Before(deadline) {
		deadline = o.pending.ExpiresAt
	}
	return deadline
}

func (o *redditLoginOperation) expirePending() bool {
	if o.lock == nil || o.now().Before(o.deadline()) {
		return false
	}
	o.close()
	return true
}

func (o *redditLoginOperation) handle(ctx context.Context, m redditLoginMessage) redditLoginStatus {
	fail := func(code string) redditLoginStatus { return redditLoginStatus{Status: "error", Code: code} }
	if m.Action == "cancel" {
		if o.lock == nil || m.ID != o.request.ID {
			return fail("restart_login")
		}
		o.close()
		return redditLoginStatus{Status: "cancelled", ID: m.ID}
	}
	if m.Action == "continue" {
		if o.lock == nil || m.ID != o.request.ID || o.pending == nil || m.ChallengeID != o.pending.ID {
			return fail("restart_login")
		}
		if !o.now().Before(o.pending.ExpiresAt) || !o.now().Before(o.operation.Budget.DeadlineAt) {
			o.close()
			return fail("restart_login")
		}
		if len(m.Code) > 128 {
			return fail("invalid_input")
		}
		bounded, cancel := context.WithDeadline(ctx, o.deadline())
		defer cancel()
		result, err := o.backend.Continue(bounded, o.operation, m.ChallengeID, strings.TrimSpace(m.Code))
		return o.finish(bounded, result, err)
	}
	if m.Action != "start" && m.Action != "harvest" {
		return fail("invalid_input")
	}
	if !validAccountID(m.ID) || len(m.Username) > 64 || len(m.Password) > 1024 {
		return fail("invalid_input")
	}
	if normalizeExpectedRedditUsername(m.Username) == "" {
		return fail("invalid_input")
	}
	if m.Action == "start" && m.Password == "" {
		return fail("invalid_input")
	}
	if o.lock != nil {
		return fail("login_busy")
	}
	if err := prepareStateDir(o.dir); err != nil {
		return fail("private_storage_unavailable")
	}
	// Single Reddit login lock across single sign-in and batch entry points so
	// two browsers are never driven at once for any Reddit account ID.
	lock, err := localfs.LockPrivate(filepath.Join(o.dir, "reddit-login.lock"))
	if err != nil {
		return fail("login_busy")
	}
	o.lock = lock
	o.request = m
	o.request.Password = ""
	o.request.Code = ""
	o.request.ChallengeID = ""
	path := accountFilePath(o.dir)
	if !filepath.IsAbs(path) || localfs.CheckDir(filepath.Dir(path)) != nil {
		o.close()
		return fail("private_storage_unavailable")
	}
	registry, err := localfs.LockPrivateWait(filepath.Join(filepath.Dir(path), ".accounts.lock"))
	if err != nil {
		o.close()
		return fail("accounts_unavailable")
	}
	f, err := loadAccounts(path)
	if os.IsNotExist(err) {
		err = nil
	}
	if err == nil {
		for _, a := range f.Accounts {
			if a.Service == "reddit_read" && a.ID == m.ID {
				copy := a
				o.original = &copy
			}
		}
	}
	if err == nil && m.Reconnect {
		if o.original == nil || !ownedRedditSessionPath(o.dir, m.ID, o.original.Path) {
			err = errors.New("invalid reconnect")
		} else {
			o.prior, err = readLocalFile(o.original.Path, 65536)
		}
	}
	full := false
	if err == nil && !m.Reconnect {
		candidate := f
		candidate.Accounts = append(candidate.Accounts, providerAccount{ID: m.ID, Service: "reddit_read", Path: filepath.Join(o.dir, "accounts", "reddit_read-"+m.ID, "session.json"), Concurrency: 1})
		if !validAccounts(candidate) {
			err = errors.New("duplicate or over-limit account")
			// Say full, as the window sign-in does, when a new ID has no
			// Reddit slot left; redditTarget's own check sees the same count.
			reddit := 0
			for _, a := range f.Accounts {
				if a.Service == "reddit_read" {
					reddit++
				}
			}
			full = o.original == nil && reddit >= maxAccountsForService("reddit_read")
		}
	}
	registry.Close()
	if err != nil {
		o.close()
		if full {
			return fail("full")
		}
		return fail("invalid_input")
	}

	owner := opaqueLoginID()
	if owner == "" {
		o.close()
		return fail("login_failed")
	}
	o.operation = redditBrowserLoginOperation{
		ProfileKey:     redditProfileKey(o.dir, m.ID),
		OperationOwner: owner,
		ConnectionID:   owner,
		Generation:     owner,
		Revision:       owner,
		RecoveryClaim:  owner,
		Budget: redditBrowserLoginBudget{
			DeadlineAt:            o.now().Add(10 * time.Minute),
			MaxBrowserAttempts:    1,
			MaxCredentialAttempts: 1,
			MaxSolverAttempts:     0,
		},
	}

	// The same route book as the window sign-in: a new login needs a
	// Webshare or Decodo route of its own (route_unavailable, route_conflict,
	// full), and a reconnect keeps the saved session's exact override.
	target, code := redditTarget(o.dir, m.ID, m.Reconnect)
	if code != "" {
		o.close()
		return fail(code)
	}
	stickyProxy := target.endpoint
	o.stickyProxy = stickyProxy
	o.target = target
	if stickyProxy != "" {
		proxyURL, proxyCloser, err := startXLoginForwardProxy(stickyProxy)
		if err != nil {
			o.close()
			return fail("login_failed")
		}
		o.proxyCloser = proxyCloser
		if proxyURL != "" {
			o.operation.ProxyURL = proxyURL
			o.operation.ProxyLease = owner
		}
	}

	bounded, cancel := context.WithDeadline(ctx, o.deadline())
	defer cancel()
	if m.Action == "harvest" {
		result, err := o.backend.Harvest(bounded, o.operation)
		return o.finish(bounded, result, err)
	}
	if !o.skipPrecheck {
		if result, harvestErr := o.backend.Harvest(bounded, o.operation); harvestErr == nil && result != nil && result.Session != nil && hasRequiredRedditCookies(result.Session) {
			if o.harvestMatchesExpected(bounded, result.Session) {
				return o.finish(bounded, result, nil)
			}
		}
	}
	result, err := o.backend.Start(bounded, redditBrowserLoginRequest{
		Username:  normalizeExpectedRedditUsername(m.Username),
		Password:  m.Password,
		Operation: o.operation,
	})
	return o.finish(bounded, result, err)
}

func (o *redditLoginOperation) harvestMatchesExpected(ctx context.Context, s *redditBrowserLoginSession) bool {
	if !hasRequiredRedditCookies(s) {
		return false
	}
	cookies := map[string]string{}
	for k, v := range s.Cookies {
		if k != "" && v != "" {
			cookies[k] = v
		}
	}
	cookies["token_v2"] = s.TokenV2
	cookies["reddit_session"] = s.RedditSession
	cookies["csrf_token"] = s.CSRFToken
	session := worker.RedditSession{
		Username: normalizeExpectedRedditUsername(o.request.Username),
		Token:    s.TokenV2,
		Cookies:  cookies,
		Proxy:    o.stickyProxy,
	}
	verifyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	identity, err := o.verify(verifyCtx, session)
	if err != nil || verifyCtx.Err() != nil {
		return false
	}
	expected := normalizeExpectedRedditUsername(o.request.Username)
	if expected == "" || !strings.EqualFold(expected, identity.Username) {
		return false
	}
	return true
}

func hasRequiredRedditCookies(s *redditBrowserLoginSession) bool {
	if s == nil {
		return false
	}
	return strings.TrimSpace(s.TokenV2) != "" &&
		strings.TrimSpace(s.RedditSession) != "" &&
		strings.TrimSpace(s.CSRFToken) != ""
}

func (o *redditLoginOperation) finish(ctx context.Context, result *redditBrowserLoginResult, err error) redditLoginStatus {
	failure := func(code string) redditLoginStatus { o.close(); return redditLoginStatus{Status: "error", Code: code} }
	if err != nil {
		if ctx.Err() != nil {
			return failure("cancelled")
		}
		var e *redditBrowserLoginError
		if errors.As(err, &e) {
			switch e.Kind {
			case "browser_closed":
				return failure("browser_closed")
			case "challenge_expired", "owner_mismatch":
				return failure("restart_login")
			case "service", "transport":
				return failure("runtime_unavailable")
			case "rate_limited":
				delay := int(e.RetryAfter.Seconds())
				o.close()
				return redditLoginStatus{Status: "error", Code: "cooldown", RetryAfter: delay}
			}
		}
		return failure("login_failed")
	}
	if result == nil {
		return failure("login_failed")
	}
	if result.Challenge != nil {
		c := result.Challenge
		if c.ID == "" || len(c.ID) > 256 || strings.IndexFunc(c.ID, unicode.IsControl) >= 0 || c.ExpiresAt.IsZero() || !o.now().Before(c.ExpiresAt) || c.ExpiresAt.After(o.operation.Budget.DeadlineAt) {
			return failure("restart_login")
		}
		o.pending = c
		return redditLoginStatus{
			Status:      "pending",
			ID:          o.request.ID,
			ChallengeID: c.ID,
			Method:      safeLoginLabel(c.Method),
			ExpiresAt:   c.ExpiresAt,
		}
	}
	if !hasRequiredRedditCookies(result.Session) {
		return failure("verification_failed")
	}
	cookies := map[string]string{}
	for k, v := range result.Session.Cookies {
		if k != "" && v != "" {
			cookies[k] = v
		}
	}
	cookies["token_v2"] = result.Session.TokenV2
	cookies["reddit_session"] = result.Session.RedditSession
	cookies["csrf_token"] = result.Session.CSRFToken

	session := worker.RedditSession{
		Username: normalizeExpectedRedditUsername(o.request.Username),
		Token:    result.Session.TokenV2,
		Cookies:  cookies,
		Proxy:    o.stickyProxy,
	}
	verifyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	identity, err := o.verify(verifyCtx, session)
	if err != nil || verifyCtx.Err() != nil {
		return failure("verification_failed")
	}
	expectedUser := normalizeExpectedRedditUsername(o.request.Username)
	if expectedUser != "" && !strings.EqualFold(expectedUser, identity.Username) {
		return failure("identity_mismatch")
	}
	session.Username = identity.Username
	if ctx.Err() != nil {
		return failure("cancelled")
	}
	// As the window sign-in: the route must not have changed during the
	// login, and the saved session keeps only an exact override, so a
	// default route follows later Webshare/Decodo changes like reads do.
	if current, code := redditTarget(o.dir, o.request.ID, o.request.Reconnect); code != "" || current != o.target {
		return failure("account_changed")
	}
	session.Proxy = o.target.override
	if err := o.commit(ctx, session, identity); err != nil {
		if errors.Is(err, errDuplicateRedditIdentity) {
			return failure("duplicate_account")
		}
		if errors.Is(err, errRedditIdentityMismatch) {
			return failure("identity_mismatch")
		}
		return failure("account_changed")
	}
	id := o.request.ID
	username := identity.Username
	o.close()
	return redditLoginStatus{Status: "updated", ID: id, Username: username}
}

func (o *redditLoginOperation) commit(ctx context.Context, session worker.RedditSession, identity worker.VerifiedRedditIdentity) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := ctxDeadline(o.now(), o.deadline()); err != nil {
		return err
	}
	raw, err := json.Marshal(session)
	if err != nil {
		return err
	}
	defer clear(raw)
	stamp := sha256.Sum256(raw)
	identity.Stamp = hex.EncodeToString(stamp[:])
	if !validRedditIdentity(identity) {
		return errRedditIdentityUnverified
	}
	path := accountFilePath(o.dir)
	before, err := loadAccounts(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	exclude := ""
	if o.original != nil {
		exclude = o.original.Path
	}
	if err := verifyRegisteredRedditIdentities(ctx, o.dir, before, exclude, o.verify); err != nil {
		return err
	}
	lock, err := lockAccountRegistry(o.dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	registry, err := loadAccounts(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	account := providerAccount{ID: o.request.ID, Service: "reddit_read", Concurrency: 1}
	found := false
	for _, current := range registry.Accounts {
		if current.Service == "reddit_read" && current.ID == account.ID {
			found = true
			if !o.request.Reconnect || o.original == nil || current != *o.original {
				return errors.New("account changed")
			}
			account = current
		}
	}
	if o.request.Reconnect {
		if !found || !ownedRedditSessionPath(o.dir, account.ID, account.Path) {
			return errors.New("account removed")
		}
		current, err := readLocalFile(account.Path, 65536)
		if err != nil || !bytes.Equal(current, o.prior) {
			clear(current)
			return errors.New("session changed")
		}
		clear(current)
	} else {
		if found {
			return errors.New("account added")
		}
		account.Path, err = newOwnedRedditSessionPath(o.dir, account.ID)
		if err != nil {
			return err
		}
	}
	candidate := registry
	if !o.request.Reconnect {
		candidate.Accounts = append(append([]providerAccount(nil), registry.Accounts...), account)
		if !validAccounts(candidate) {
			return errors.New("account limit")
		}
	}
	identityLock, err := lockRedditIdentities(o.dir)
	if err != nil {
		return err
	}
	defer identityLock.Close()
	identities, err := loadRedditIdentities(o.dir)
	if err != nil {
		return err
	}
	previous := identities.Identities[filepath.Clean(account.Path)]
	if o.request.Reconnect && validRedditIdentity(previous) && previous.ID != identity.ID {
		return errRedditIdentityMismatch
	}
	if err := rejectDuplicateRedditIdentity(registry, identities, account, identity); err != nil {
		return err
	}
	pruneRedditIdentities(&identities, candidate, account.Path)
	identities.Identities[filepath.Clean(account.Path)] = identity
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := writeRedditIdentities(o.dir, identities); err != nil {
		return err
	}
	if err := localfs.WriteAtomic(account.Path, raw, o.request.Reconnect); err != nil {
		return err
	}
	if !o.request.Reconnect {
		body, err := json.Marshal(candidate)
		if err != nil || writeLocalFile(filepath.Dir(path), filepath.Base(path), body) != nil {
			_ = os.Remove(account.Path)
			return errors.New("cannot save account registry")
		}
	}
	return nil
}

// redditLoginCommand is a private JSON-lines conversation for persistent-browser
// Reddit sign-in. EOF cancels the in-flight request, disposes the browser hold
// and closes the browser helper.
func redditLoginCommand(input io.Reader, output io.Writer) error {
	return redditLoginCommandWithBackend(input, output, nil, nil)
}

func redditLoginCommandWithBackend(input io.Reader, output io.Writer, backend redditLoginBackend, verify redditSessionVerifier) error {
	dir := os.Getenv("SCARLETT_STATE_DIR")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return errors.New("private storage unavailable")
		}
		dir = config.DefaultStateDir(home)
	}
	if !filepath.IsAbs(dir) {
		return errors.New("state directory must be absolute")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var runtime *xloginruntime.Manager
	if backend == nil {
		resourceDir := os.Getenv("SCARLETT_X_LOGIN_RESOURCE_DIR")
		if resourceDir == "" && os.Getenv("SCARLETT_X_LOGIN_URL") == "" {
			exe, err := os.Executable()
			if err != nil {
				return errors.New("browser runtime unavailable")
			}
			resourceDir, err = installedXLoginResourceDir(exe)
			if err != nil {
				return errors.New("browser runtime unavailable")
			}
		}
		runtime = xloginruntime.New(xloginruntime.Config{ResourceDir: resourceDir, StateDir: dir, BrowserPath: os.Getenv("SCARLETT_X_LOGIN_BROWSER")})
		defer func() {
			shutdown, done := context.WithTimeout(context.Background(), 10*time.Second)
			defer done()
			_ = runtime.Close(shutdown)
		}()
		backend = &lazyRedditLoginBackend{runtime: runtime}
	}
	messages := make(chan redditLoginMessage, 1)
	var active atomic.Value
	active.Store("")
	var cancelled atomic.Value
	cancelled.Store("")
	defer func() {
		if id := cancelled.Load().(string); id != "" {
			_ = json.NewEncoder(output).Encode(redditLoginStatus{Status: "cancelled", ID: id})
		}
	}()
	go func() {
		defer close(messages)
		defer cancel()
		scanner := bufio.NewScanner(input)
		scanner.Buffer(make([]byte, 4096), 16384)
		for scanner.Scan() {
			raw := scanner.Bytes()
			var m redditLoginMessage
			d := json.NewDecoder(strings.NewReader(string(raw)))
			d.DisallowUnknownFields()
			if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF {
				m = redditLoginMessage{Action: "invalid"}
			}
			if m.Action == "cancel" && validAccountID(m.ID) && active.Load().(string) == m.ID {
				cancelled.Store(m.ID)
				cancel()
				return
			}
			if (m.Action == "start" || m.Action == "harvest") && validAccountID(m.ID) && active.Load().(string) == "" {
				active.Store(m.ID)
			}
			select {
			case messages <- m:
			case <-ctx.Done():
				return
			default:
				return
			}
		}
	}()
	operation := newRedditLoginOperation(dir, backend)
	if verify != nil {
		operation.verify = verify
	}
	defer func() {
		if operation != nil {
			operation.close()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
			if operation != nil && operation.expirePending() {
				active.Store("")
				if err := json.NewEncoder(output).Encode(redditLoginStatus{Status: "error", Code: "restart_login"}); err != nil {
					return nil
				}
			}
		case m, ok := <-messages:
			if !ok {
				return nil
			}
			result := operation.handle(ctx, m)
			if operation.lock == nil {
				active.Store("")
			} else {
				active.Store(operation.request.ID)
			}
			m.Password = ""
			m.Code = ""
			if ctx.Err() != nil {
				return nil
			}
			if err := json.NewEncoder(output).Encode(result); err != nil {
				return errors.New("login owner unavailable")
			}
		}
	}
}

// redditLoginTerminalCommand keeps credentials off argv and never echoes input.
func redditLoginTerminalCommand(args []string, input io.Reader, output io.Writer) error {
	if len(args) != 1 && len(args) != 2 {
		return errors.New("usage: accounts login-reddit ID [reconnect]")
	}
	id := args[0]
	if !validAccountID(id) {
		return errors.New("invalid account selection")
	}
	reconnect := len(args) == 2 && args[1] == "reconnect"
	if len(args) == 2 && !reconnect {
		return errors.New("invalid login mode")
	}
	terminal, ok := input.(*os.File)
	if !ok || !term.IsTerminal(int(terminal.Fd())) {
		return errors.New("interactive login requires a terminal; use accounts login-reddit with no arguments for protected JSON-lines stdin")
	}
	prompt := func(label string) (string, error) {
		fmt.Fprintln(output, label)
		raw, e := term.ReadPassword(int(terminal.Fd()))
		fmt.Fprintln(output)
		defer clear(raw)
		return string(raw), e
	}
	username, err := prompt("Reddit username (hidden):")
	if err != nil {
		return errors.New("login input unavailable")
	}
	password, err := prompt("Reddit password (hidden):")
	if err != nil {
		return errors.New("login input unavailable")
	}
	reader, writer := io.Pipe()
	responsesR, responsesW := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	defer responsesR.Close()
	defer responsesW.Close()
	go func() { _ = redditLoginCommand(reader, responsesW); _ = responsesW.Close() }()
	encoder := json.NewEncoder(writer)
	if err := encoder.Encode(redditLoginMessage{Action: "start", ID: id, Reconnect: reconnect, Username: username, Password: password}); err != nil {
		return errors.New("login helper unavailable")
	}
	password = ""
	decoder := json.NewDecoder(responsesR)
	for {
		var result redditLoginStatus
		if decoder.Decode(&result) != nil {
			return errors.New("login helper unavailable")
		}
		if result.Status != "pending" {
			return json.NewEncoder(output).Encode(result)
		}
		_ = json.NewEncoder(output).Encode(result)
		code, err := prompt("Complete challenge in browser then press Enter (or enter 2FA code, or type cancel):")
		if err != nil {
			return errors.New("login input unavailable")
		}
		message := redditLoginMessage{Action: "continue", ID: id, Code: code, ChallengeID: result.ChallengeID}
		if strings.EqualFold(strings.TrimSpace(code), "cancel") {
			message = redditLoginMessage{Action: "cancel", ID: id}
		}
		if encoder.Encode(message) != nil {
			return errors.New("login helper unavailable")
		}
	}
}
