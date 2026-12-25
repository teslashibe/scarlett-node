package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/localfs"
)

func connectionsFixture(t *testing.T) string {
	t.Helper()
	dir := identityRegistryFixture(t)
	for _, s := range []string{"X", "REDDIT", "WEB"} {
		t.Setenv("SCARLETT_"+s+"_EGRESS_PROXY", "")
		t.Setenv("SCARLETT_"+s+"_EGRESS_PROXY_SECOND", "")
	}
	return dir
}

func connectionFixtureRequest(t *testing.T, q connectionRequest, want string) connectionReport {
	t.Helper()
	raw, _ := json.Marshal(q)
	var out bytes.Buffer
	if err := connectionCommand(bytes.NewReader(raw), &out, fixtureRedditAccountsCommand); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"fixturesecret", "fixtureuser", "synthetic-first", "@p.webshare.io", os.Getenv("SCARLETT_STATE_DIR")} {
		if strings.Contains(out.String(), v) {
			t.Fatal("sensitive field in native report")
		}
	}
	var r connectionReport
	if json.Unmarshal(out.Bytes(), &r) != nil || r.Result != want {
		t.Fatalf("wanted %q, got %q", want, r.Result)
	}
	return r
}

func TestDesktopWebshareWebUK(t *testing.T) {
	dir := connectionsFixture(t)
	q := connectionRequest{Op: "preview", Service: "web", UK: true, Endpoint: "http://fixtureuser-us-rotate:fixturesecret%40%3A@p.webshare.io:80"}
	r := connectionFixtureRequest(t, q, "ok")
	path := filepath.Join(dir, "web-egress-proxy")
	if _, err := os.Stat(path); !os.IsNotExist(err) || !r.Routes[0].UK || r.Routes[0].Kind != "webshare" || r.Routes[0].Number != 0 {
		t.Fatal("preview wrote state or incorrectly described web rotation")
	}
	q.Op = "save"
	q.Stamp = "stale"
	connectionFixtureRequest(t, q, "changed")
	q.Stamp = r.Stamp
	lockDir := filepath.Join(dir, "attempts")
	if err := localfs.EnsureDir(lockDir); err != nil {
		t.Fatal(err)
	}
	lock, err := localfs.LockPrivate(filepath.Join(lockDir, ".lock"))
	if err != nil {
		t.Fatal(err)
	}
	connectionFixtureRequest(t, q, "running")
	lock.Close()
	connectionFixtureRequest(t, q, "ok")
	connectionFixtureRequest(t, q, "changed")
	raw, err := readLocalFile(path, 4096)
	if err != nil || !strings.Contains(string(raw), "fixtureuser-gb-rotate:") {
		t.Fatal("wrong gateway username or unsafe permissions")
	}
	t.Setenv("SCARLETT_COORDINATOR", "https://example.org")
	t.Setenv("SCARLETT_VERIFIER", "127.0.0.1:7047")
	t.Setenv("SCARLETT_PROVER", "scarlett-prover")
	t.Setenv("SCARLETT_PROFILE", "synthetic")
	t.Setenv("SCARLETT_SERVICES", "web")
	t.Setenv("SCARLETT_EXECUTOR", config.ExecutorServices)
	t.Setenv("SCARLETT_WEB_BROWSER", "on")
	t.Setenv("SCARLETT_WEB_CONCURRENCY", "8")
	t.Setenv("SCARLETT_WEB_BROWSER_CONCURRENCY", "4")
	c, err := config.Load()
	if err != nil || c.WebEgress() != "proxy" || c.WebEgressProxy.Host != "p.webshare.io" || c.WebBrowserConcurrency != 4 || c.WebConcurrency != 8 || !c.WebBrowser {
		t.Fatal("saved web route and browser limits weren't loaded", err)
	}
	if runtime.GOOS != "windows" {
		if os.Chmod(path, 0644) != nil {
			t.Fatal("chmod failed")
		}
		if _, err := config.Load(); err == nil {
			t.Fatal("unsafe proxy silently went direct")
		}
		if os.Chmod(path, 0600) != nil {
			t.Fatal("chmod failed")
		}
	}
	q = connectionRequest{Op: "preview", Service: "web", Direct: true}
	q.Stamp = connectionFixtureRequest(t, q, "ok").Stamp
	q.Op = "save"
	connectionFixtureRequest(t, q, "ok")
	if c, err := config.Load(); err != nil || c.WebEgress() != "direct" {
		t.Fatal("failed to restore direct")
	}
	for _, endpoint := range []string{"http://fixtureuser-rotate:fixturesecret@other.invalid:80", "socks5://fixtureuser-11:fixturesecret@p.webshare.io:1080", "http://broken:fixturesecret@p.webshare.io:80"} {
		connectionFixtureRequest(t, connectionRequest{Op: "preview", Service: "web", UK: true, Endpoint: endpoint}, "invalid")
	}
}

func TestDesktopRoutesAndMixedImport(t *testing.T) {
	dir := connectionsFixture(t)
	save := func(service string, n int) {
		q := connectionRequest{Op: "preview", Service: service, UK: true, Endpoint: fmt.Sprintf("http://fixtureuser-%d:fixturesecret@p.webshare.io:80", n)}
		q.Stamp = connectionFixtureRequest(t, q, "ok").Stamp
		q.Op = "save"
		connectionFixtureRequest(t, q, "ok")
	}
	save("x_read", 300)
	save("reddit_read", 300)
	file := func(name, body string) string {
		path := filepath.Join(dir, name+".json")
		if writePrivateFixture(path, []byte(body), 0600) != nil {
			t.Fatal("write failed")
		}
		return path
	}
	x := file("one", `{"auth_token":"synthetic-first","ct0":"csrf"}`)
	other := file("alias", `{"auth_token":"synthetic-other","ct0":"csrf"}`)
	reddit := file("two", `{"token":"fixturesecret"}`)
	bad := file("invalid", `{"token":"bad","auth_token":"ambiguous"}`)
	own := file("override", `{"token":"fixturesecret2","proxy":"http://fixtureuser-gb-300:fixturesecret@p.webshare.io:80"}`)
	q := connectionRequest{Op: "stage", Paths: []string{x, reddit, x, bad, filepath.Join(dir, "missing.json"), own, other}}
	r := connectionFixtureRequest(t, q, "ok")
	if len(r.Files) != 7 {
		t.Fatal("missing rows")
	}
	for i, want := range []string{"eligible", "eligible", "duplicate", "invalid", "unreadable", "conflict", "eligible"} {
		if r.Files[i].Result != want || r.Files[i].Index != i {
			t.Fatalf("row %d: %s", i, r.Files[i].Result)
		}
	}
	if a, b := r.Files[0].Route, r.Files[1].Route; !a.UK || a.ID != "x01" || a.Number != 300 || b.ID != "r02" || b.Number != 301 {
		t.Fatal("failed to allocate distinct UK routes")
	}
	commit := func(i int, want string) {
		row := r.Files[i]
		connectionFixtureRequest(t, connectionRequest{Op: "import", Paths: []string{q.Paths[i]}, ID: row.Route.ID, Stamp: row.Stamp}, want)
	}
	commit(0, "connected")
	commit(0, "duplicate")
	commit(1, "connected")
	commit(6, "duplicate")
	if a, err := loadAccounts(accountFilePath(dir)); err != nil || len(a.Accounts) != 2 {
		t.Fatal("incorrect import count")
	}
	connectionFixtureRequest(t, connectionRequest{Op: "preview", Service: "web", UK: true, Endpoint: "http://fixtureuser-300:fixturesecret@p.webshare.io:80"}, "conflict")
	connectionFixtureRequest(t, connectionRequest{Op: "preview", Service: "reddit_read", UK: true, Endpoint: "http://fixtureuser-299:fixturesecret@p.webshare.io:80"}, "conflict")
	file("alias", `{"auth_token":"distinct","ct0":"csrf"}`)
	commit(6, "changed")
	if runtime.GOOS != "windows" {
		if os.Chmod(x, 0644) != nil {
			t.Fatal("chmod failed")
		}
		if connectionFixtureRequest(t, q, "ok").Files[0].Result != "unreadable" {
			t.Fatal("shared file accepted")
		}
	}
}

func TestDesktopRoutePreviewCapacityAndBinding(t *testing.T) {
	dir := connectionsFixture(t)
	var paths []string
	for i := 0; i < 33; i++ {
		path := filepath.Join(dir, fmt.Sprint(i)+".json")
		if writePrivateFixture(path, []byte(fmt.Sprintf(`{"ct0":"csrf","auth_token":"item%d"}`, i)), 0600) != nil {
			t.Fatal("fixture failed")
		}
		paths = append(paths, path)
	}
	r := connectionFixtureRequest(t, connectionRequest{Op: "stage", Paths: paths}, "ok")
	if r.Files[31].Route.ID != "x32" || r.Files[32].Result != "full" {
		t.Fatal("invalid limit")
	}
	if err := localfs.WriteAtomic(filepath.Join(dir, "x-egress-proxy"), []byte("http://fixtureuser-rotate:fixturesecret@p.webshare.io:80"), true); err != nil {
		t.Fatal(err)
	}
	connectionFixtureRequest(t, connectionRequest{Op: "import", Paths: paths[:1], ID: "x01", Stamp: r.Files[0].Stamp}, "changed")
}

func TestDecodoWebRoute(t *testing.T) {
	dir := connectionsFixture(t)
	raw := "http://user-fixtureuser-country-gb:fixturesecret%40%3A@gate.decodo.com:7000"
	q := connectionRequest{Op: "preview", Service: "web", Endpoint: raw}
	r := connectionFixtureRequest(t, q, "ok")
	if r.Routes[0].Kind != "decodo" || r.Routes[0].UK || r.Routes[0].Number != 0 {
		t.Fatal("wrong Decodo preview")
	}
	q.Op, q.Stamp = "save", r.Stamp
	connectionFixtureRequest(t, q, "ok")
	if got, err := readLocalFile(filepath.Join(dir, "web-egress-proxy"), 4096); err != nil || string(got) != raw {
		t.Fatal("Decodo settings changed on save")
	}
	if r := connectionFixtureRequest(t, connectionRequest{Op: "routes"}, "ok"); r.Routes[0].Kind != "decodo" {
		t.Fatal("wrong saved provider")
	}
	q.Op, q.Stamp, q.UK = "preview", "", true
	connectionFixtureRequest(t, q, "invalid")
	q.UK = false
	for _, endpoint := range []string{"http://gate.decodo.com:7000", "http://fixtureuser@gate.decodo.com:7000", "socks5://gate.decodo.com:7000", "http://fixtureuser:fixturesecret@gate.decodo.com:7000/unsafe"} {
		q.Endpoint = endpoint
		connectionFixtureRequest(t, q, "invalid")
	}
}

func TestDesktopProxyPair(t *testing.T) {
	dir := connectionsFixture(t)
	const dec = "http://user-fixtureuser-country-gb:fixturesecret%40%3A@gate.decodo.com:7000"
	var prev string
	for service, ws := range map[string]string{"web": "rotate", "reddit_read": "201", "x_read": "101"} {
		first := "http://fixtureuser-" + ws + ":fixturesecret@p.webshare.io:80"
		q := connectionRequest{Op: "preview", Service: service, Endpoint: first}
		save := func(q connectionRequest) connectionReport {
			t.Helper()
			q.Stamp = connectionFixtureRequest(t, q, "ok").Stamp
			q.Op = "save"
			return connectionFixtureRequest(t, q, "ok")
		}
		save(q)
		q.Keep, q.Endpoint, q.Second = "webshare", "", dec
		r := save(q)
		count := 0
		for _, row := range r.Routes {
			if row.Service != service {
				continue
			}
			if row.ID == "" {
				if row.Kind != "webshare" || row.Second != "decodo" {
					t.Fatal("wrong source summary")
				}
				count++
			} else if row.Second != "" {
				t.Fatal("second displayed on individual account")
			}
		}
		if count != 1 {
			t.Fatal("missing source summary")
		}
		a, b, e := config.ReadProxyPair(dir, proxyNames[service])
		if e != nil || a != first || b != dec {
			t.Fatal("provider settings changed")
		}
		if service != "web" {
			account := func(n string) string {
				value, err := config.AccountProxyURL(dir, service, service[:1]+n)
				if err != nil {
					t.Fatal(err)
				}
				return value
			}
			even := account("02")
			if !strings.Contains(account("01"), "@p.webshare.io:80") || !strings.Contains(even, "-session-") || !strings.Contains(even, "fixturesecret%40%3A@gate.decodo.com:7000") || even != account("02") || even == prev || even == account("04") {
				t.Fatal("inconsistent account routing")
			}
			prev = even
			b, err := loadRoutes(dir, accountFile{}, connectionRequest{})
			if err != nil || b.route(service, service[:1]+"02", "").Kind != "decodo" || b.route(service, service[:1]+"02", first).Kind != "webshare" {
				t.Fatal("assignment mismatch")
			}
		}
		stale := connectionRequest{Op: "preview", Service: service, Keep: "webshare"}
		stale.Stamp = connectionFixtureRequest(t, stale, "ok").Stamp
		stale.Op = "save"
		q.Second = strings.Replace(dec, "-gb", "-fr", 1)
		save(q)
		connectionFixtureRequest(t, stale, "changed")
		q.Second, q.KeepSecond = "", "decodo"
		save(q)
		q.Keep, q.KeepSecond = "decodo", ""
		save(q)
		a, b, e = config.ReadProxyPair(dir, proxyNames[service])
		if e != nil || !strings.Contains(a, "-fr") || b != "" {
			t.Fatal("could not keep second provider alone")
		}
		if service != "web" {
			for _, bad := range []string{strings.Replace(dec, "-gb", "-gb-session-123", 1), strings.Replace(dec, "7000", "7001", 1)} {
				connectionFixtureRequest(t, connectionRequest{Op: "preview", Service: service, Endpoint: bad}, "invalid")
			}
		}
		q.Second = dec
		connectionFixtureRequest(t, q, "invalid")
		q.Direct = true
		connectionFixtureRequest(t, q, "invalid")
		save(connectionRequest{Op: "preview", Service: service, Direct: true})
	}
}

func TestProxyPairRefusesTornSettings(t *testing.T) {
	dir := connectionsFixture(t)
	if config.WriteProxyPair(dir, "x-egress-proxy", "http://fixtureuser-1:fixturesecret@p.webshare.io:80", "http://user-fixtureuser:fixturesecret@gate.decodo.com:7000") != nil {
		t.Fatal("write")
	}
	if err := localfs.WriteAtomic(filepath.Join(dir, "x-egress-proxy"), []byte(""), true); err != nil {
		t.Fatal(err)
	}
	if _, err := config.AccountProxyURL(dir, "x_read", "x02"); err == nil {
		t.Fatal("torn settings allowed")
	}
}
