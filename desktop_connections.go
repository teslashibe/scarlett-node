package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/localfs"
	"github.com/teslashibe/scarlett-node/internal/webproxy"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

// Only the native picker supplies paths. All requests, including proxy values,
// use bounded stdin. No helper error includes file contents, names or endpoints.
type connectionRequest struct {
	Op         string   `json:"op"`
	Service    string   `json:"service,omitempty"`
	Second     string   `json:"second,omitempty"`
	Keep       string   `json:"keep,omitempty"`
	KeepSecond string   `json:"keepSecond,omitempty"`
	Endpoint   string   `json:"endpoint,omitempty"`
	UK         bool     `json:"uk,omitempty"`
	Direct     bool     `json:"direct,omitempty"`
	Paths      []string `json:"paths,omitempty"`
	ID         string   `json:"id,omitempty"`
	Stamp      string   `json:"stamp,omitempty"`
}
type routeRow struct {
	Service  string `json:"service"`
	ID       string `json:"id"`
	Second   string `json:"second,omitempty"`
	Kind     string `json:"kind"`
	UK       bool   `json:"uk"`
	Number   int    `json:"number"`
	Saved    bool   `json:"saved"`
	Override bool   `json:"override"`
	Conflict string `json:"conflict"`
	key      string
}
type importRow struct {
	Index  int      `json:"index"`
	Route  routeRow `json:"route"`
	Result string   `json:"result"`
	Stamp  string   `json:"stamp"` // native only, excluded from webview responses
}
type connectionReport struct {
	Routes  []routeRow  `json:"routes,omitempty"`
	Files   []importRow `json:"files,omitempty"`
	Changed int         `json:"changed"`
	Result  string      `json:"result"`
	Stamp   string      `json:"stamp"`
}

var errConnection = errors.New("desktop connection unavailable")
var proxyNames = map[string]string{"x_read": "x-egress-proxy", "reddit_read": "reddit-egress-proxy", "web": "web-egress-proxy"}

type routeBook struct {
	bases  map[string]*config.WebProxy
	saved  map[string]routeRow
	counts map[string]int
	owners map[string]string
	tokens map[[32]byte]bool
}

func routeIndex(s, id string) string { return s + "/" + id }

// Only change a known Webshare gateway username with a sticky or rotating suffix.
// Reject ambiguous usernames instead of guessing where the account ID ends.
var webshareUser = regexp.MustCompile(`(?i)^([a-z0-9_]+)(?:-([a-z]{2}))?-(rotate|[1-9][0-9]*)$`)

func ukEndpoint(p *config.WebProxy) (string, error) {
	if p == nil || webproxy.Gateway(p.Host) != webproxy.Webshare {
		return "", errConnection
	}
	u, err := url.Parse(p.URL())
	if err != nil || u.User == nil {
		return "", errConnection
	}
	m := webshareUser.FindStringSubmatch(u.User.Username())
	pw, ok := u.User.Password()
	if m == nil || !ok || pw == "" {
		return "", errConnection
	}
	u.User = url.UserPassword(m[1]+"-gb-"+strings.ToLower(m[3]), pw)
	return u.String(), nil
}

func describeRoute(s, id string, p *config.WebProxy, override bool) routeRow {
	r := routeRow{Service: s, ID: id, Kind: "direct", Override: override}
	if p == nil {
		return r
	}
	r.Kind = "custom"
	if (s == "web" || p.Port == 7000) && webproxy.Gateway(p.Host) == webproxy.Decodo {
		r.Kind = "decodo"
		if u, err := url.Parse(p.URL()); err == nil && u.User != nil {
			name := strings.ToLower(u.User.Username())
			if strings.Contains(name, "-session-") {
				r.key = "decodo/" + name
			}
		}
		return r
	}
	if webproxy.Gateway(p.Host) != webproxy.Webshare {
		return r
	}
	if s == "web" {
		r.Kind = "webshare"
	}
	u, err := url.Parse(p.URL())
	if err != nil || u.User == nil {
		return r
	}
	name := u.User.Username()
	i := strings.LastIndexByte(name, '-')
	if i <= 0 {
		return r
	}
	r.UK = strings.HasSuffix(strings.ToLower(name[:i]), "-gb")
	if strings.EqualFold(name[i+1:], "rotate") {
		r.Kind = "webshare"
		return r
	}
	n, err := strconv.Atoi(name[i+1:])
	if err != nil || n < 1 || n > 2147483647 {
		return r
	}
	r.Kind = "webshare"
	r.Number = n
	// Compare subscription and geography privately, never return a username.
	r.key = strings.ToLower(name[:i+1]) + strconv.Itoa(n)
	return r
}
func (b *routeBook) route(s, id, own string) routeRow {
	p := b.bases[s]
	if own != "" {
		parsed, err := config.ParseSocialProxy(own)
		if err != nil {
			return routeRow{Service: s, ID: id, Kind: "unknown", Override: true}
		}
		p = parsed
	} else if id != "" {
		if s == "x_read" {
			p = p.ForAccount(id)
		} else if s == "reddit_read" {
			p = p.ForRedditAccount(id)
		}
	}
	r := describeRoute(s, id, p, own != "")
	if r.key != "" {
		r.Conflict = b.owners[r.key]
	}
	return r
}
func (b *routeBook) reserve(r routeRow) {
	b.saved[routeIndex(r.Service, r.ID)] = r
	b.counts[r.Service]++
	if r.key != "" {
		if prior := b.owners[r.key]; prior != "" {
			original := b.saved[prior]
			original.Conflict = routeIndex(r.Service, r.ID)
			b.saved[prior] = original
		} else {
			b.owners[r.key] = routeIndex(r.Service, r.ID)
		}
	}
}
func validDesktopProxy(service string, p *config.WebProxy) bool {
	if p == nil || service == "web" {
		return true
	}
	switch webproxy.Gateway(p.Host) {
	case webproxy.Webshare:
		base := *p
		base.Second = nil
		p = &base
		return describeRoute(service, "", p.ForAccount("x01"), false).Number > 0 && describeRoute(service, "", p.ForAccount("x100"), false).Number > 0
	case webproxy.Decodo:
		u, err := url.Parse(p.URL())
		if err != nil || u.User == nil || p.Port != 7000 {
			return false
		}
		user := strings.ToLower(u.User.Username())
		return strings.HasPrefix(user, "user-") && len(user) > 5 && !strings.Contains(user, "-session-") && !strings.Contains(user, "-sessionduration-")
	}
	return false
}

// Only a provider name crosses the bridge when retaining a private URL.
func (q *connectionRequest) prepare(dir string) bool {
	name := proxyNames[q.Service]
	if name == "" {
		return false
	}
	if q.Direct {
		return q.Endpoint == "" && q.Second == "" && !q.UK && q.Keep == "" && q.KeepSecond == ""
	}
	if q.Keep != "" || q.KeepSecond != "" {
		first, second, err := config.ReadProxyPair(dir, name)
		if err != nil {
			return false
		}
		current, err := config.ProxyPair(q.Service, first, second)
		if err != nil || current == nil {
			return false
		}
		retain := func(kind string, value *string) bool {
			if kind == "" {
				return true
			}
			if *value != "" || (kind != "decodo" && kind != "webshare") {
				return false
			}
			if describeRoute(q.Service, "", current, false).Kind == kind {
				*value = first
				return true
			}
			if current.Second != nil && describeRoute(q.Service, "", current.Second, false).Kind == kind {
				*value = second
				return true
			}
			return false
		}
		if !retain(q.Keep, &q.Endpoint) || !retain(q.KeepSecond, &q.Second) {
			return false
		}
	}
	if q.Endpoint == "" {
		return false
	}
	p, err := config.ProxyPair(q.Service, q.Endpoint, q.Second)
	if err != nil || p == nil {
		return false
	}
	if q.UK {
		if webproxy.Gateway(p.Host) == webproxy.Webshare && q.Keep == "" {
			q.Endpoint, err = ukEndpoint(p)
		} else if p.Second != nil && q.KeepSecond == "" {
			q.Second, err = ukEndpoint(p.Second)
		} else {
			return false
		}
		if err != nil {
			return false
		}
		p, err = config.ProxyPair(q.Service, q.Endpoint, q.Second)
		if err != nil {
			return false
		}
	}
	return validDesktopProxy(q.Service, p) && validDesktopProxy(q.Service, p.Second)
}

func loadRoutes(dir string, reg accountFile, q connectionRequest) (*routeBook, error) {
	b := &routeBook{map[string]*config.WebProxy{}, map[string]routeRow{}, map[string]int{}, map[string]string{}, map[[32]byte]bool{}}
	for service, name := range proxyNames {
		value, second, err := config.ReadProxyPair(dir, name)
		if err != nil {
			return nil, errConnection
		}
		if q.Service == service && (q.Op == "preview" || q.Op == "save") {
			value, second = q.Endpoint, q.Second
		}
		b.bases[service], err = config.ProxyPair(service, value, second)
		if err != nil {
			return nil, errConnection
		}
	}
	// A sticky web route reserves its number too. Rotating requests have no fixed number.
	if web := b.route("web", "", ""); web.key != "" {
		b.owners[web.key] = "web/pages"
	}
	if base := b.bases["web"]; base != nil && base.Second != nil {
		if r := describeRoute("web", "", base.Second, false); r.key != "" {
			b.owners[r.key] = "web/pages"
		}
	}
	for _, a := range reg.Accounts {
		if !sessionAccountService(a.Service) {
			continue
		}
		raw, err := readLocalFile(a.Path, 65536)
		var c struct {
			Proxy string
			Token string
			Auth  string `json:"auth_token"`
		}
		invalid := err != nil || json.Unmarshal(raw, &c) != nil
		clear(raw)
		token := c.Token
		if a.Service == "x_read" {
			c.Proxy = ""
			token = c.Auth
		}
		if token != "" {
			b.tokens[sha256.Sum256([]byte(a.Service+"/"+token))] = true
		}
		r := b.route(a.Service, a.ID, c.Proxy)
		if invalid && a.Service == "reddit_read" {
			r = routeRow{Service: a.Service, ID: a.ID, Kind: "unknown"}
		}
		r.Saved = true
		b.reserve(r)
	}
	return b, nil
}
func (b *routeBook) rows(reg accountFile) []routeRow {
	out := []routeRow{b.route("web", "", "")}
	for _, s := range []string{"reddit_read", "x_read"} {
		out = append(out, b.route(s, s[:1]+"01", ""))
		out[len(out)-1].ID = "" // base label, independent of a saved override
		for n := 1; n <= maxAccountsForService(s); n++ {
			id := fmt.Sprintf("%s%02d", s[:1], n)
			if _, ok := b.saved[routeIndex(s, id)]; !ok {
				out = append(out, b.route(s, id, ""))
			}
		}
	}
	for _, a := range reg.Accounts {
		if r, ok := b.saved[routeIndex(a.Service, a.ID)]; ok {
			out = append(out, r)
		}
	}
	for i, r := range out {
		if base := b.bases[r.Service]; r.ID == "" && base != nil && base.Second != nil {
			out[i].Second = describeRoute(r.Service, "", base.Second, false).Kind
		}
	}
	return out
}

// A preview is bound to the bytes read, the service, the proposed local ID
// and the effective route. A changed file or route requires a fresh preview.
func planImport(b *routeBook, path, id string) (importRow, []byte) {
	row := importRow{Result: "unreadable"}
	if !filepath.IsAbs(path) || !strings.EqualFold(filepath.Ext(path), ".json") {
		return row, nil
	}
	raw, err := readLocalFile(path, 65536)
	if err != nil {
		return row, nil
	}
	defer clear(raw)
	row.Result = "invalid"
	var c struct {
		Auth  string `json:"auth_token"`
		CT    string `json:"ct0"`
		Token string `json:"token"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return row, nil
	}
	s, own, token := "x_read", "", c.Auth
	var credential []byte
	if c.Token != "" && c.Auth == "" && c.CT == "" {
		session, valid := worker.ParseRedditSession(raw)
		if !valid {
			return row, nil
		}
		s, own, token = "reddit_read", session.Proxy, c.Token
		credential = raw
	} else if c.Token == "" && validImportCookie(c.Auth, 64) && validImportCookie(c.CT, 160) {
		credential, _ = json.Marshal(map[string]string{"auth_token": c.Auth, "ct0": c.CT})
	} else {
		return row, nil
	}
	row.Route.Service = s
	key := sha256.Sum256([]byte(s + "/" + token))
	if b.tokens[key] {
		row.Result = "duplicate"
		return row, nil
	}
	if b.counts[s] >= maxAccountsForService(s) {
		row.Result = "full"
		return row, nil
	}
	if id != "" && !validAccountID(id) {
		return row, nil
	}
	// Prefer a free, non-overlapping number. Never move existing accounts.
	for i := 1; i <= maxAccountsForService(s); i++ {
		next := fmt.Sprintf("%s%02d", s[:1], i)
		if id != "" && id != next {
			continue
		}
		if _, used := b.saved[routeIndex(s, next)]; used {
			continue
		}
		row.Route = b.route(s, next, own)
		if row.Route.Conflict == "" {
			break
		}
	}
	if row.Route.ID == "" {
		row.Result = "taken"
		return row, nil
	}
	if row.Route.Conflict != "" || row.Route.Kind == "unknown" {
		row.Result = "conflict"
		return row, nil
	}
	row.Result = "eligible"
	sum := sha256.New()
	sum.Write(raw)
	fmt.Fprintf(sum, "\000%s\000%s\000%s", s, row.Route.ID, b.bases[s].URL())
	if p := b.bases[s]; p != nil && p.Second != nil {
		fmt.Fprintf(sum, "\000%s", p.Second.URL())
	}
	row.Stamp = fmt.Sprintf("%x", sum.Sum(nil))
	b.tokens[key] = true
	b.reserve(row.Route)
	return row, bytes.Clone(credential)
}
func validImportCookie(v string, max int) bool {
	if len(v) == 0 || len(v) > max || strings.ContainsAny(v, ";=\\\"") {
		return false
	}
	for _, ch := range v {
		if ch < 33 || ch > 126 {
			return false
		}
	}
	return true
}
func desktopConnections(input io.Reader, out io.Writer) error {
	return connectionCommand(input, out, accountsCommand)
}

func connectionCommand(input io.Reader, out io.Writer, connect func([]string, io.Reader, io.Writer) error) error {
	return connectionCommandWithVerifier(input, out, connect, verifyRedditAccountSession)
}

func connectionCommandWithVerifier(input io.Reader, out io.Writer, connect func([]string, io.Reader, io.Writer) error, verify redditSessionVerifier) error {
	raw, err := io.ReadAll(io.LimitReader(input, 65537))
	defer clear(raw)
	var q connectionRequest
	if err != nil || len(raw) > 65536 || json.Unmarshal(raw, &q) != nil {
		return errConnection
	}
	dir := os.Getenv("SCARLETT_STATE_DIR")
	if !filepath.IsAbs(dir) || prepareStateDir(dir) != nil {
		return errConnection
	}
	lock, err := lockAccountRegistry(dir)
	if err != nil {
		return errConnection
	}
	defer lock.Close()
	reg, err := loadAccounts(accountFilePath(dir))
	if err != nil && !os.IsNotExist(err) {
		return errConnection
	}
	report := connectionReport{Result: "ok"}
	send := func(status string) error { report.Result = status; return json.NewEncoder(out).Encode(report) }
	if q.Op == "preview" || q.Op == "save" {
		if !q.prepare(dir) {
			return send("invalid")
		}
	} else if q.Second != "" || q.Keep != "" || q.KeepSecond != "" {
		return send("invalid")
	}
	b, err := loadRoutes(dir, reg, q)
	if err != nil {
		return errConnection
	}
	switch q.Op {
	case "routes":
		report.Routes = b.rows(reg)
	case "preview", "save":
		report.Routes = b.rows(reg)
		// Include current assignments and the proposal. Refuse stale confirmation.
		digest := sha256.New()
		for _, s := range []string{"x_read", "reddit_read", "web"} {
			first, second, e := config.ReadProxyPair(dir, proxyNames[s])
			if e != nil {
				return errConnection
			}
			fmt.Fprintf(digest, "%q%q", first, second)
		}
		fmt.Fprintf(digest, "%q%q%q", q.Service, q.Endpoint, q.Second)
		if json.NewEncoder(digest).Encode(report.Routes) != nil {
			return errConnection
		}
		report.Stamp = fmt.Sprintf("%x", digest.Sum(nil))
		for _, r := range report.Routes {
			if q.Service == "web" && r.Saved && r.Conflict == "web/pages" {
				return send("conflict")
			}
			if r.Service != q.Service || !r.Saved || r.Override {
				continue
			}
			report.Changed++
			if r.Conflict != "" || r.Kind == "unknown" {
				return send("conflict")
			}
		}
		if q.Op == "save" {
			if q.Stamp != report.Stamp {
				return send("changed")
			}
			attempts := filepath.Join(dir, "attempts")
			if localfs.EnsureDir(attempts) != nil {
				return errConnection
			}
			run, e := localfs.LockPrivate(filepath.Join(attempts, ".lock"))
			if e != nil {
				return send("running")
			}
			defer run.Close()
			if config.WriteProxyPair(dir, proxyNames[q.Service], q.Endpoint, q.Second) != nil {
				return errConnection
			}
		}
	case "plan_repair", "repair":
		if q.Service != "" || q.Endpoint != "" || q.Direct || q.UK || len(q.Paths) != 0 {
			return send("invalid")
		}
		if q.Op == "plan_repair" {
			report.Routes = b.rows(reg)
			for _, account := range reg.Accounts {
				proposal, ok := planRedditRepair(dir, b, account)
				if !ok {
					continue
				}
				row := proposal.row
				row.Index = len(report.Files)
				report.Files = append(report.Files, row)
				clear(proposal.credential)
			}
			return send("ok")
		}
		if q.Stamp == "" || !validAccountID(q.ID) {
			return send("invalid")
		}
		for _, account := range reg.Accounts {
			if account.Service != "reddit_read" || account.ID != q.ID {
				continue
			}
			proposal, ok := planRedditRepair(dir, b, account)
			if !ok {
				return send("changed")
			}
			defer clear(proposal.credential)
			if q.Stamp != proposal.row.Stamp {
				return send("changed")
			}
			attempts := filepath.Join(dir, "attempts")
			if localfs.EnsureDir(attempts) != nil {
				return errConnection
			}
			run, e := localfs.LockPrivate(filepath.Join(attempts, ".lock"))
			if e != nil {
				return send("running")
			}
			defer run.Close()
			lock.Close()
			return send(proposal.apply(dir, reg, account, verify))
		}
		return send("changed")
	case "stage", "import":
		if len(q.Paths) == 0 || len(q.Paths) > 64 {
			return errConnection
		}
		if q.Op == "import" && (len(q.Paths) != 1 || q.ID == "" || q.Stamp == "") {
			return errConnection
		}
		for i, path := range q.Paths {
			row, credential := planImport(b, path, q.ID)
			row.Index = i
			if q.Op == "stage" {
				clear(credential)
				report.Files = append(report.Files, row)
				continue
			}
			defer clear(credential)
			if row.Result != "eligible" {
				return send(row.Result)
			}
			if row.Stamp != q.Stamp {
				return send("changed")
			}
			lock.Close() // account admission takes its own lock and validates the actual identity
			var reply bytes.Buffer
			if err := connect([]string{"connect", row.Route.Service, row.Route.ID, "1"}, bytes.NewReader(credential), &reply); err != nil {
				var r struct{ Code string }
				if json.Unmarshal(reply.Bytes(), &r) == nil && r.Code == "duplicate_account" {
					return send("duplicate")
				}
				// A post-commit warm-up failure must not automatically repeat provider work.
				current, readErr := loadAccounts(accountFilePath(dir))
				if readErr != nil && !os.IsNotExist(readErr) {
					return send("check")
				}
				for _, a := range current.Accounts {
					if a.Service == row.Route.Service && a.ID == row.Route.ID {
						return send("check")
					}
				}
				return send("failed")
			}
			return send("connected")
		}
	default:
		return errConnection
	}
	return send("ok")
}
