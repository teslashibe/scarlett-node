package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/teslashibe/scarlett-node/internal/localfs"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

func syntheticRedditCLIIdentity(_ context.Context, session worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
	identity := worker.VerifiedRedditIdentity{ID: "t2_fixture", Username: "Annual-Monitor6423"}
	if strings.Contains(session.Token, "distinct") || strings.Contains(session.Token, "external") {
		identity.ID, identity.Username = "t2_other", "Other-User"
	}
	return identity, nil
}

func fixtureRedditAccountsCommand(args []string, input io.Reader, output io.Writer) error {
	return accountsCommandWithVerifiers(args, input, output, syntheticCLIIdentity, syntheticRedditCLIIdentity)
}

func redditCredential(token string) string {
	return `{"username":"Annual-Monitor6423","token":"` + token + `","cookies":{"token_v2":"` + token + `","reddit_session":"session","csrf_token":"csrf"},"proxy":"socks5://user:pass@p.webshare.io:1080"}`
}

func TestRedditAccountCLIConnectListAndDuplicate(t *testing.T) {
	dir := identityRegistryFixture(t)
	var output bytes.Buffer
	if err := fixtureRedditAccountsCommand([]string{"connect", "reddit_read", "r01", "1"}, strings.NewReader(redditCredential("first")), &output); err != nil {
		t.Fatal(err)
	}
	registry, err := loadAccounts(accountFilePath(dir))
	if err != nil || len(registry.Accounts) != 1 || registry.Accounts[0].Service != "reddit_read" {
		t.Fatal("Reddit account not registered", registry, err)
	}
	identity, err := verifiedRedditIdentity(dir, registry.Accounts[0].Path)
	if err != nil || identity.ID != "t2_fixture" || identity.Username != "Annual-Monitor6423" {
		t.Fatal("verified Reddit identity missing", identity, err)
	}
	output.Reset()
	if err := fixtureRedditAccountsCommand([]string{"list"}, nil, &output); err != nil || !strings.Contains(output.String(), `"username":"Annual-Monitor6423"`) || strings.Contains(output.String(), "t2_fixture") {
		t.Fatal("Reddit account list projection incorrect", output.String(), err)
	}
	output.Reset()
	err = fixtureRedditAccountsCommand([]string{"connect", "reddit_read", "alias", "1"}, strings.NewReader(redditCredential("second")), &output)
	if err == nil || !strings.Contains(output.String(), `"code":"duplicate_account"`) {
		t.Fatal("duplicate Reddit identity admitted", err, output.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "accounts", "reddit_read-alias", "session.json")); !os.IsNotExist(err) {
		t.Fatal("rejected alias retained credentials")
	}
}

func TestRedditAccountCLIExternalAddUsesSavedStickyProxy(t *testing.T) {
	dir := identityRegistryFixture(t)
	path := filepath.Join(dir, "r01.json")
	if err := writeLocalFile(dir, "r01.json", []byte(redditCredential("saved"))); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	calls := 0
	verify := func(_ context.Context, session worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		calls++
		if session.Proxy != "socks5://user:pass@p.webshare.io:1080" {
			t.Fatal("saved sticky proxy not preserved", session.Proxy)
		}
		return syntheticRedditCLIIdentity(context.Background(), session)
	}
	t.Setenv("SCARLETT_REDDIT_EGRESS_PROXY", "socks5://qvxmslta-us-994526:password@p.webshare.io:1080")
	if err := accountsCommandWithVerifiers([]string{"add", "reddit_read", "r01", path, "1"}, nil, &output, syntheticCLIIdentity, verify); err != nil || calls != 1 {
		t.Fatal("external saved Reddit session rejected", err, calls)
	}
}

func TestRedditAccountCLIAssignsGlobalStickyProxyByAccountID(t *testing.T) {
	identityRegistryFixture(t)
	t.Setenv("SCARLETT_REDDIT_EGRESS_PROXY", "socks5://qvxmslta-us-994526:password@p.webshare.io:1080")
	var output bytes.Buffer
	verify := func(_ context.Context, session worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		u, err := url.Parse(session.Proxy)
		if err != nil || u.User.Username() != "qvxmslta-us-994527" {
			t.Fatal("r02 did not receive consecutive sticky endpoint", session.Proxy, err)
		}
		return syntheticRedditCLIIdentity(context.Background(), session)
	}
	raw := strings.Replace(redditCredential("saved"), `,"proxy":"socks5://user:pass@p.webshare.io:1080"`, "", 1)
	if err := accountsCommandWithVerifiers([]string{"connect", "reddit_read", "r02", "1"}, strings.NewReader(raw), &output, syntheticCLIIdentity, verify); err != nil {
		t.Fatal(err)
	}
}

func TestRedditAccountCLIReconnectIdentityAndPriorBytes(t *testing.T) {
	dir := identityRegistryFixture(t)
	var output bytes.Buffer
	if err := fixtureRedditAccountsCommand([]string{"connect", "reddit_read", "r01", "1"}, strings.NewReader(redditCredential("first")), &output); err != nil {
		t.Fatal(err)
	}
	registry, _ := loadAccounts(accountFilePath(dir))
	path := registry.Accounts[0].Path
	output.Reset()
	if err := fixtureRedditAccountsCommand([]string{"reconnect", "reddit_read", "r01"}, strings.NewReader(redditCredential("distinct")), &output); err == nil || !strings.Contains(output.String(), "identity_mismatch") {
		t.Fatal("reconnect changed Reddit identity", err, output.String())
	}
	before, _ := readLocalFile(path, 65536)
	after, _ := readLocalFile(path, 65536)
	if !bytes.Equal(before, after) {
		t.Fatal("failed reconnect replaced prior session")
	}
	output.Reset()
	if err := fixtureRedditAccountsCommand([]string{"reconnect", "reddit_read", "r01"}, strings.NewReader(redditCredential("renewed")), &output); err != nil {
		t.Fatal("same-identity reconnect failed", err, output.String())
	}
	after, _ = readLocalFile(path, 65536)
	if bytes.Equal(before, after) {
		t.Fatal("successful reconnect kept old session")
	}
}

func TestRedditAccountCLIConcurrentAddsRecheckIdentity(t *testing.T) {
	identityRegistryFixture(t)
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	verify := func(context.Context, worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		started <- struct{}{}
		<-release
		return worker.VerifiedRedditIdentity{ID: "t2_fixture", Username: "Annual-Monitor6423"}, nil
	}
	var outputs [2]bytes.Buffer
	var results [2]error
	var group sync.WaitGroup
	for i, name := range []string{"r01", "r02"} {
		group.Add(1)
		go func(i int, name string) {
			defer group.Done()
			results[i] = accountsCommandWithVerifiers([]string{"connect", "reddit_read", name, "1"}, strings.NewReader(redditCredential("same")), &outputs[i], syntheticCLIIdentity, verify)
		}(i, name)
	}
	<-started
	<-started
	close(release)
	group.Wait()
	success, duplicates := 0, 0
	for i, err := range results {
		if err == nil {
			success++
		} else if strings.Contains(outputs[i].String(), "duplicate_account") {
			duplicates++
		}
	}
	if success != 1 || duplicates != 1 {
		t.Fatal("concurrent verification bypassed duplicate admission", success, duplicates)
	}
}

func TestRedditIdentitySidecarPrivateBoundedAndStampBound(t *testing.T) {
	dir := identityRegistryFixture(t)
	path := filepath.Join(dir, "session.json")
	writePrivateFixture(path, []byte(redditCredential("saved")), 0600)
	identity := worker.VerifiedRedditIdentity{ID: "2lop85efz2", Username: "Annual-Monitor6423", Stamp: worker.RedditSessionStamp(path)}
	if err := saveRedditIdentity(dir, path, identity); err != nil {
		t.Fatal(err)
	}
	file, err := localfs.OpenPrivate(redditIdentitiesPath(dir))
	if err != nil {
		t.Fatal("identity sidecar is not private")
	}
	file.Close()
	writePrivateFixture(path, []byte(redditCredential("changed")), 0600)
	if _, err := verifiedRedditIdentity(dir, path); !errors.Is(err, errRedditIdentityUnverified) {
		t.Fatal("stale verified identity survived credential replacement")
	}
	for _, raw := range []string{
		`{"version":2,"identities":{}}`,
		`{"version":2,"version":1,"identities":{}}`,
		`{"version":1,"identities":{},"unexpected":"field"}`,
		`{"version":1,"identities":null}`,
	} {
		if err := writeLocalFile(dir, "reddit-identities.json", []byte(raw)); err != nil {
			t.Fatal(err)
		}
		if _, err := loadRedditIdentities(dir); err == nil {
			t.Fatal("malformed Reddit identity metadata accepted")
		}
	}
}

func TestRedditAccountCLIVerificationFailureIsSanitized(t *testing.T) {
	identityRegistryFixture(t)
	var output bytes.Buffer
	err := accountsCommandWithVerifiers([]string{"connect", "reddit_read", "r01", "1"}, strings.NewReader(redditCredential("secret")), &output, syntheticCLIIdentity, func(context.Context, worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		return worker.VerifiedRedditIdentity{}, errors.New("secret provider failure")
	})
	if err == nil || output.String() != "{\"code\":\"verification_failed\",\"status\":\"error\"}\n" || strings.Contains(err.Error(), "secret") {
		t.Fatal("provider failure was not bounded", err, output.String())
	}
}

func TestRedditAccountCLIRemoveReuseGetsFreshStorage(t *testing.T) {
	dir := identityRegistryFixture(t)
	var output bytes.Buffer
	call := func(args []string, input string) error {
		output.Reset()
		return fixtureRedditAccountsCommand(args, strings.NewReader(input), &output)
	}
	if err := call([]string{"connect", "reddit_read", "r01", "1"}, redditCredential("first")); err != nil {
		t.Fatal(err)
	}
	before, _ := loadAccounts(accountFilePath(dir))
	oldPath := before.Accounts[0].Path
	oldRaw, _ := readLocalFile(oldPath, 65536)
	for range 2 {
		if err := call([]string{"remove", "reddit_read", "r01"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := call([]string{"connect", "reddit_read", "r01", "1"}, redditCredential("distinct")); err != nil {
		t.Fatal(err)
	}
	after, _ := loadAccounts(accountFilePath(dir))
	if after.Accounts[0].Path == oldPath || !ownedRedditSessionPath(dir, "r01", after.Accounts[0].Path) {
		t.Fatal("reused nickname overwrote retained generation")
	}
	retained, _ := readLocalFile(oldPath, 65536)
	if !bytes.Equal(retained, oldRaw) {
		t.Fatal("removal/reuse changed old credentials")
	}
}

func TestRedditCredentialVerificationRejectsLateCancellation(t *testing.T) {
	dir := identityRegistryFixture(t)
	path := filepath.Join(dir, "session.json")
	writePrivateFixture(path, []byte(redditCredential("saved")), 0600)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	identity, err := verifyRedditCredential(ctx, dir, "r01", path, func(context.Context, worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		cancel()
		return worker.VerifiedRedditIdentity{ID: "t2_fixture", Username: "Annual-Monitor6423"}, nil
	})
	if err == nil || identity.ID != "" {
		t.Fatal("cancelled Reddit verification accepted late success")
	}
}

func TestRedditAccountCLIListCoexistsWithX(t *testing.T) {
	identityRegistryFixture(t)
	var output bytes.Buffer
	if err := fixtureRedditAccountsCommand([]string{"connect", "x_read", "x01", "1"}, strings.NewReader(`{"auth_token":"synthetic-x","ct0":"csrf"}`), &output); err != nil {
		t.Fatal(err)
	}
	if err := fixtureRedditAccountsCommand([]string{"connect", "reddit_read", "r01", "1"}, strings.NewReader(redditCredential("reddit")), &output); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := fixtureRedditAccountsCommand([]string{"list"}, nil, &output); err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if json.Unmarshal(output.Bytes(), &rows) != nil || len(rows) != 2 || rows[0]["service"] != "x_read" || rows[1]["service"] != "reddit_read" {
		t.Fatal("X and Reddit accounts did not coexist", output.String())
	}
}
