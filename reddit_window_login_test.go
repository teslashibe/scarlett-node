package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/teslashibe/scarlett-node/internal/localfs"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

const browserRoute = "http://fixture-gb-201:fixturesecret@p.webshare.io:80"

type redditTestWindow struct {
	token   string
	pending bool
	closed  bool
}

func (w *redditTestWindow) Close() { w.closed = true }
func (w *redditTestWindow) Finish() (map[string]string, error) {
	if w.pending {
		w.pending = false
		return nil, nil
	}
	return map[string]string{"token_v2": w.token, "reddit_session": "session", "csrf_token": "csrf"}, nil
}

func setBrowserRoute(t *testing.T, dir, endpoint string) {
	t.Helper()
	if err := localfs.WriteAtomic(filepath.Join(dir, "reddit-egress-proxy"), []byte(endpoint), true); err != nil {
		t.Fatal(err)
	}
}

func simulateRedditLogin(t *testing.T, dir, id, token, wantProxy string, reconnect bool, change func(), want string) {
	t.Helper()
	in, owner := io.Pipe()
	defer owner.Close()
	reader, out := io.Pipe()
	defer reader.Close()
	window := &redditTestWindow{token: token, pending: true}
	opened, checked := false, false
	done := make(chan error, 1)
	go func() {
		defer out.Close()
		done <- runRedditLogin(dir, in, out, func(_ context.Context, p string) (redditWindow, error) {
			opened = true
			if wantProxy == "" || p != wantProxy && !(strings.HasPrefix(wantProxy, "socks5:") && strings.HasPrefix(p, "http://127.0.0.1:")) {
				t.Error("incorrect browser routing")
			}
			return window, nil
		}, func(ctx context.Context, s worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
			if !checked && s.Proxy != wantProxy {
				t.Error("incorrect verification route")
			}
			checked = true
			return syntheticRedditCLIIdentity(ctx, s)
		})
	}()
	encoder, decoder := json.NewEncoder(owner), json.NewDecoder(reader)
	receive := func(want string) {
		t.Helper()
		var resp map[string]string
		if err := decoder.Decode(&resp); err != nil {
			t.Fatal(err)
		}
		if len(resp) != 2 || resp["status"] != want && (resp["status"] != "error" || resp["code"] != want) {
			t.Fatalf("expected %s, got %q %q", want, resp["status"], resp["code"])
		}
	}
	if err := encoder.Encode(redditLoginRequest{Action: "start", ID: id, Reconnect: reconnect}); err != nil {
		t.Fatal(err)
	}
	if wantProxy != "" {
		receive("pending")
		if change != nil {
			change()
		}
		if want == "restart_login" {
			owner.Close()
		} else {
			finish := redditLoginRequest{Action: "finish", ID: id}
			if err := encoder.Encode(finish); err != nil {
				t.Fatal(err)
			}
			receive("pending")
			if err := encoder.Encode(finish); err != nil {
				t.Fatal(err)
			}
		}
	}
	receive(want)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("browser not released")
	}
	if opened != (wantProxy != "") || window.closed != opened {
		t.Fatal("wrong browser lifecycle")
	}
	if checked != (want == "updated" || want == "identity_mismatch" || want == "duplicate_account") {
		t.Fatal("unexpected verification")
	}
}

func TestRedditBrowserAdmission(t *testing.T) {
	dir := connectionsFixture(t)
	simulateRedditLogin(t, dir, "r01", "first", "", false, nil, "route_unavailable")
	setBrowserRoute(t, dir, browserRoute)
	simulateRedditLogin(t, dir, "r01", "first", browserRoute, false, nil, "restart_login")
	if _, err := os.Stat(accountFilePath(dir)); err == nil {
		t.Fatal("cancel created account")
	}
	simulateRedditLogin(t, dir, "r01", "first", browserRoute, false, nil, "updated")
	simulateRedditLogin(t, dir, "r01", "first", "", false, nil, "account_changed")
	simulateRedditLogin(t, dir, "r02", "second", strings.Replace(browserRoute, "201", "202", 1), false, nil, "duplicate_account")
	simulateRedditLogin(t, dir, "r01", "distinct", browserRoute, true, nil, "identity_mismatch")
	simulateRedditLogin(t, dir, "r01", "changed", browserRoute, true, func() {
		setBrowserRoute(t, dir, strings.Replace(browserRoute, "201", "301", 1))
	}, "account_changed")
	reg, err := loadAccounts(accountFilePath(dir))
	if err != nil || len(reg.Accounts) != 1 {
		t.Fatal("unexpected registry change")
	}
	prior, err := worker.ReadRedditSession(reg.Accounts[0].Path)
	if err != nil || prior.Token != "first" || prior.Proxy != "" {
		t.Fatal("prior session changed")
	}
}

func TestRedditBrowserKeepsExactOverride(t *testing.T) {
	dir := connectionsFixture(t)
	const own = "socks5://fixture-us-201:pass@p.webshare.io:1080"
	raw := strings.Replace(redditCredential("first"), "socks5://user:pass@p.webshare.io:1080", own, 1)
	if err := fixtureRedditAccountsCommand([]string{"connect", "reddit_read", "r01", "1"}, strings.NewReader(raw), io.Discard); err != nil {
		t.Fatal(err)
	}
	setBrowserRoute(t, dir, strings.Replace(own, "201", "200", 1))
	simulateRedditLogin(t, dir, "r02", "second", "", false, nil, "route_conflict")
	simulateRedditLogin(t, dir, "r01", "renewed", own, true, nil, "updated")
	reg, err := loadAccounts(accountFilePath(dir))
	if err != nil || len(reg.Accounts) != 1 {
		t.Fatal("registry changed")
	}
	saved, err := worker.ReadRedditSession(reg.Accounts[0].Path)
	if err != nil || saved.Proxy != own || saved.Token != "renewed" {
		t.Fatal("lost override or session")
	}
}
