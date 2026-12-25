package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/localfs"
	"github.com/teslashibe/scarlett-node/internal/worker"
	"github.com/teslashibe/scarlett-node/internal/xloginruntime"
)

type redditLoginRequest struct {
	Action    string `json:"action"`
	ID        string `json:"id"`
	Reconnect bool   `json:"reconnect"`
}

type redditLoginTarget struct {
	account  providerAccount
	stamp    string
	endpoint string
	override string
}

// Match the routing precedence used by Reddit verification and reads. A
// reconnect keeps its exact session override, even when defaults changed.
func redditTarget(dir, id string, reconnect bool) (redditLoginTarget, string) {
	var target redditLoginTarget
	if !validAccountID(id) {
		return target, "invalid_input"
	}
	lock, err := lockAccountRegistry(dir)
	if err != nil {
		return target, "accounts_unavailable"
	}
	defer lock.Close()
	reg, err := loadAccounts(accountFilePath(dir))
	if err != nil && !os.IsNotExist(err) {
		return target, "accounts_unavailable"
	}
	routes, err := loadRoutes(dir, reg, connectionRequest{})
	if err != nil {
		return target, "route_unavailable"
	}
	for _, a := range reg.Accounts {
		if a.Service == "reddit_read" && a.ID == id {
			target.account = a
			break
		}
	}
	if (target.account.Path != "") != reconnect {
		return target, "account_changed"
	}
	if reconnect {
		path := target.account.Path
		if !ownedRedditSessionPath(dir, id, path) {
			return target, "account_changed"
		}
		target.stamp = redditCredentialStamp(path)
		prior, err := worker.ReadRedditSession(path)
		if err != nil || target.stamp == "" || target.stamp != redditCredentialStamp(path) {
			return target, "account_changed"
		}
		target.override = prior.Proxy
	} else if routes.counts["reddit_read"] >= maxAccountsForService("reddit_read") {
		return target, "full"
	}
	r := routes.route("reddit_read", id, target.override)
	if r.Kind != "decodo" && (r.Kind != "webshare" || r.Number == 0) {
		return target, "route_unavailable"
	}
	if !reconnect && r.Conflict != "" {
		return target, "route_conflict"
	}
	target.endpoint = target.override
	if target.endpoint == "" {
		target.endpoint = routes.bases["reddit_read"].ForRedditAccount(id).URL()
		if config.RedditEgressProxyURL(dir, id) != target.endpoint {
			return target, "route_unavailable"
		}
	}
	return target, ""
}

type redditWindow interface {
	Finish() (map[string]string, error)
	Close()
}
type redditOpener func(context.Context, string) (redditWindow, error)

func redditWindowLoginCommand(input io.Reader, out io.Writer) error {
	dir := os.Getenv("SCARLETT_STATE_DIR")
	cfg := xloginruntime.Config{StateDir: dir, ResourceDir: os.Getenv("SCARLETT_X_LOGIN_RESOURCE_DIR"), BrowserPath: os.Getenv("SCARLETT_X_LOGIN_BROWSER")}
	return runRedditLogin(dir, input, out, func(ctx context.Context, proxy string) (redditWindow, error) {
		return xloginruntime.StartReddit(ctx, cfg, proxy)
	}, verifyRedditAccountSession)
}

// The owner pipe is held open for one operator action. EOF, timeout and closing
// Chrome all end the operation without overwriting a saved account.
func runRedditLogin(dir string, input io.Reader, out io.Writer, open redditOpener, verify redditSessionVerifier) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	send := func(status, code string) error {
		return json.NewEncoder(out).Encode(map[string]string{"status": status, "code": code})
	}
	fail := func(code string) error { return send("error", code) }
	if !filepath.IsAbs(dir) || prepareStateDir(dir) != nil {
		return fail("private_storage_unavailable")
	}
	messages := make(chan redditLoginRequest, 1)
	go func() {
		defer cancel()
		scan := bufio.NewScanner(input)
		scan.Buffer(make([]byte, 1024), 2048)
		for scan.Scan() {
			var req redditLoginRequest
			d := json.NewDecoder(bytes.NewReader(scan.Bytes()))
			d.DisallowUnknownFields()
			if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF {
				return
			}
			select {
			case messages <- req:
			case <-ctx.Done():
				return
			}
		}
	}()
	var req redditLoginRequest
	select {
	case req = <-messages:
	case <-ctx.Done():
		return fail("restart_login")
	}
	if req.Action != "start" || !validAccountID(req.ID) {
		return fail("invalid_input")
	}
	// One Reddit login lock for the window, password and batch sign-ins.
	lock, err := localfs.LockPrivate(filepath.Join(dir, "reddit-login.lock"))
	if err != nil {
		return fail("login_busy")
	}
	defer lock.Close()
	target, code := redditTarget(dir, req.ID, req.Reconnect)
	if code != "" {
		return fail(code)
	}
	proxy, forwarder, err := startXLoginForwardProxy(target.endpoint)
	if err != nil || proxy == "" {
		return fail("route_unavailable")
	}
	if forwarder != nil {
		defer forwarder.Close()
	}
	browser, err := open(ctx, proxy)
	if err != nil {
		return fail("runtime_unavailable")
	}
	defer browser.Close()
	var cookies map[string]string
	for cookies == nil {
		if err := send("pending", ""); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return fail("restart_login")
		case finish := <-messages:
			if finish.Action != "finish" || finish.ID != req.ID || finish.Reconnect {
				return fail("invalid_input")
			}
		}
		cookies, err = browser.Finish()
		if err != nil || ctx.Err() != nil {
			return fail("restart_login")
		}
	}
	browser.Close()
	current, code := redditTarget(dir, req.ID, req.Reconnect)
	if code != "" || current != target || ctx.Err() != nil {
		return fail("account_changed")
	}
	raw, err := json.Marshal(worker.RedditSession{Cookies: cookies, Token: cookies["token_v2"], Proxy: target.override})
	defer clear(raw)
	if err != nil {
		return fail("verification_failed")
	}
	if _, ok := worker.ParseRedditSession(raw); !ok {
		return fail("verification_failed")
	}
	args := []string{"connect", "reddit_read", req.ID, "1"}
	if req.Reconnect {
		args = []string{"reconnect", "reddit_read", req.ID}
	}
	// Guard the first verification immediately before provider I/O. The existing
	// admission path checks identities, duplicate registrations and prior bytes.
	first := true
	bound := func(parent context.Context, s worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		if first {
			first = false
			if s.Proxy != target.endpoint {
				return worker.VerifiedRedditIdentity{}, errConnection
			}
		}
		check, done := context.WithCancel(parent)
		defer done()
		stop := context.AfterFunc(ctx, done)
		defer stop()
		if ctx.Err() != nil {
			return worker.VerifiedRedditIdentity{}, ctx.Err()
		}
		return verify(check, s)
	}
	var reply bytes.Buffer
	err = accountsCommandWithVerifiers(args, bytes.NewReader(raw), &reply, nil, bound)
	if err != nil {
		var safe struct{ Code string }
		if json.Unmarshal(reply.Bytes(), &safe) == nil && (safe.Code == "duplicate_account" || safe.Code == "identity_mismatch") {
			return fail(safe.Code)
		}
		return fail("verification_failed")
	}
	return send("updated", "")
}
