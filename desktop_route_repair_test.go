package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/teslashibe/scarlett-node/internal/localfs"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

func repairFixture(t *testing.T) (string, providerAccount) {
	t.Helper()
	dir := connectionsFixture(t)
	setBrowserRoute(t, dir, browserRoute)
	for _, entry := range []struct{ id, token string }{{"r01", "original"}, {"r14", "distinct"}} {
		raw := strings.Replace(redditCredential(entry.token), "socks5://user:pass@p.webshare.io:1080", browserRoute, 1)
		if err := fixtureRedditAccountsCommand([]string{"connect", "reddit_read", entry.id, "1"}, strings.NewReader(raw), io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	reg, err := loadAccounts(accountFilePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	return dir, reg.Accounts[1]
}

func TestReviewedRedditRouteRepair(t *testing.T) {
	dir, account := repairFixture(t)
	snapshot, err := os.ReadFile(account.Path)
	if err != nil {
		t.Fatal(err)
	}
	plan := connectionFixtureRequest(t, connectionRequest{Op: "plan_repair"}, "ok")
	if len(plan.Files) != 1 || plan.Files[0].Route.ID != "r14" || plan.Files[0].Route.Number != 214 || !plan.Files[0].Route.UK {
		t.Fatal("wrong numbered proposal")
	}
	q := connectionRequest{Op: "repair", ID: "r14", Stamp: plan.Files[0].Stamp}
	// The node holds this lock while it can accept leases.
	if err := localfs.EnsureDir(filepath.Join(dir, "attempts")); err != nil {
		t.Fatal(err)
	}
	lock, err := localfs.LockPrivate(filepath.Join(dir, "attempts", ".lock"))
	if err != nil {
		t.Fatal(err)
	}
	connectionFixtureRequest(t, q, "running")
	lock.Close()
	invoke := func(want string, check redditSessionVerifier) {
		t.Helper()
		var reply bytes.Buffer
		input, _ := json.Marshal(q)
		if err := connectionCommandWithVerifier(bytes.NewReader(input), &reply, fixtureRedditAccountsCommand, check); err != nil {
			t.Fatal(err)
		}
		var result connectionReport
		if json.Unmarshal(reply.Bytes(), &result) != nil || result.Result != want || strings.Contains(reply.String(), "fixture") {
			t.Fatal("unexpected repair response")
		}
	}
	mismatch := func(ctx context.Context, s worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		s.Token = "other"
		return syntheticRedditCLIIdentity(ctx, s)
	}
	invoke("failed", mismatch)
	if raw, err := os.ReadFile(account.Path); err != nil || !bytes.Equal(raw, snapshot) {
		t.Fatal("failed verification modified session")
	}
	if _, err := verifiedRedditIdentity(dir, account.Path); err != nil {
		t.Fatal("lost original identity")
	}
	count := 0
	check := func(ctx context.Context, s worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		count++
		if s.Token != "distinct" || s.Proxy != strings.Replace(browserRoute, "201", "214", 1) {
			t.Fatal("wrong account or endpoint")
		}
		return syntheticRedditCLIIdentity(ctx, s)
	}
	invoke("repaired", check)
	invoke("changed", check)
	if count != 1 {
		t.Fatal("a stale request contacted the provider")
	}
	if r := connectionFixtureRequest(t, connectionRequest{Op: "plan_repair"}, "ok"); len(r.Files) != 0 {
		t.Fatal("still needs repair")
	}
	if _, err := verifiedRedditIdentity(dir, account.Path); err != nil {
		t.Fatal(err)
	}
	s, err := worker.ReadRedditSession(account.Path)
	if err != nil || s.Token != "distinct" || s.Cookies["reddit_session"] != "session" || s.Proxy != strings.Replace(browserRoute, "201", "214", 1) {
		t.Fatal("session damaged")
	}
}

func TestRouteRepairRejectsStaleOrOccupiedRoutes(t *testing.T) {
	dir, _ := repairFixture(t)
	plan := connectionFixtureRequest(t, connectionRequest{Op: "plan_repair"}, "ok")
	q := connectionRequest{Op: "repair", ID: "r14", Stamp: plan.Files[0].Stamp}
	other := strings.Replace(browserRoute, "201", "214", 1)
	path := filepath.Join(dir, "web-egress-proxy")
	if err := localfs.WriteAtomic(path, []byte(other), true); err != nil {
		t.Fatal(err)
	}
	connectionFixtureRequest(t, q, "changed")
	if r := connectionFixtureRequest(t, connectionRequest{Op: "plan_repair"}, "ok"); len(r.Files) > 0 {
		t.Fatal("occupied number offered")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	raw := strings.Replace(redditCredential("distinct-new"), "socks5://user:pass@p.webshare.io:1080", browserRoute, 1)
	if err := fixtureRedditAccountsCommand([]string{"reconnect", "reddit_read", "r14"}, strings.NewReader(raw), io.Discard); err != nil {
		t.Fatal(err)
	}
	connectionFixtureRequest(t, q, "changed")
	setBrowserRoute(t, dir, strings.Replace(browserRoute, "-gb-", "-us-", 1))
	if r := connectionFixtureRequest(t, connectionRequest{Op: "plan_repair"}, "ok"); len(r.Files) > 0 {
		t.Fatal("region change offered")
	}
}
