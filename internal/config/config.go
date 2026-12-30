package config

import (
	"encoding/base64"
	"errors"
	"github.com/teslashibe/scarlett-node/internal/attempts"
	"github.com/teslashibe/scarlett-node/internal/localfs"
	"github.com/teslashibe/scarlett-node/internal/webproxy"
	"hash/fnv"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const ExecutorServices = "services"

type Config struct {
	DiagnosticsDisabled      bool
	JournalLimits            attempts.Limits
	Coordinator              string
	CoordinatorCA            string
	Executor                 string
	Verifier                 string
	VerifierCA               string
	VerifierPlaintextFixture bool
	Prover                   string
	Profile                  string
	StateDir                 string
	Credential               string
	NodeID                   string
	Bid                      int64
	Services                 []string
	AccountsFile             string
	AccountsRequired         bool
	AccountCooldown          func(time.Duration)
	AccountQuotaReset        func(time.Time)
	AccountReady             func(string) bool
	LocalAccountID           string
	XSession                 string
	RedditSession            string
	ExpectedXStamp           string
	ExpectedXIdentity        string
	XMinGap                  time.Duration
	ObserveXOutcome          func(operation, verdict string, pages int) `json:"-"`
	ExpectedRedditStamp      string
	ObserveRedditRead        func(operation string, httpStatus int, served bool) `json:"-"`
	ExpectedRedditIdentity   string
	XRefresh                 time.Duration
	XPacingMode              string
	XConcurrency             int
	RedditConcurrency        int
	XAccountConcurrency      int
	WebConcurrency           int
	WebConcurrencyAuto       bool
	WebObserver              WebObserver
	WebEgressProxy           *WebProxy
	XEgressProxy             *WebProxy
	RedditEgressProxy        *WebProxy
	WebBrowser               bool
	WebBrowserConcurrency    int
	WebBrowserIdle           time.Duration
	WebSolvers               *WebSolvers
	LocalFixture             bool
	InferenceTimeout         time.Duration
	MaxInputBytes            int
}

const MaxWebBrowserConcurrency = 16

const (
	WebAutoMin   = 2
	WebAutoStart = 4
	WebAutoMax   = 16
)

type WebObserver interface {
	Hop(code string, wall time.Duration, timedOut bool)
	Done(code string, timedOut bool)
}

func Load() (Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Config{}, err
	}
	c := Config{Coordinator: os.Getenv("SCARLETT_COORDINATOR"), CoordinatorCA: os.Getenv("SCARLETT_COORDINATOR_CA_FILE"), Executor: os.Getenv("SCARLETT_EXECUTOR"), Verifier: os.Getenv("SCARLETT_VERIFIER"), VerifierCA: os.Getenv("SCARLETT_VERIFIER_CA_FILE"), VerifierPlaintextFixture: os.Getenv("SCARLETT_VERIFIER_PLAINTEXT_FIXTURE") == "1", Prover: os.Getenv("SCARLETT_PROVER"), Profile: os.Getenv("SCARLETT_PROFILE"), StateDir: os.Getenv("SCARLETT_STATE_DIR"), Credential: os.Getenv("SCARLETT_CREDENTIAL"), NodeID: os.Getenv("SCARLETT_NODE_ID"), Bid: 100, LocalFixture: os.Getenv("SCARLETT_LOCAL_FIXTURE") == "1", InferenceTimeout: 45 * time.Second, MaxInputBytes: 32768}
	c.JournalLimits = attempts.DefaultLimits()
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SCARLETT_DIAGNOSTICS"))) {
	case "", "1", "true", "on":
	case "0", "false", "off":
		c.DiagnosticsDisabled = true
	default:
		return c, errors.New("invalid SCARLETT_DIAGNOSTICS")
	}
	for name, destination := range map[string]*int{"SCARLETT_JOURNAL_MAX_RECORDS": &c.JournalLimits.MaxRecords, "SCARLETT_JOURNAL_MAX_RECORD_BYTES": &c.JournalLimits.MaxRecordBytes, "SCARLETT_JOURNAL_MAX_TERMINAL_RECORDS": &c.JournalLimits.MaxTerminalRecords} {
		if raw := os.Getenv(name); raw != "" {
			value, err := strconv.Atoi(raw)
			if err != nil || value < 1 {
				return c, errors.New("invalid " + name)
			}
			*destination = value
		}
	}
	for name, destination := range map[string]*int64{"SCARLETT_JOURNAL_MAX_TOTAL_BYTES": &c.JournalLimits.MaxTotalBytes, "SCARLETT_JOURNAL_MAX_TERMINAL_BYTES": &c.JournalLimits.MaxTerminalBytes} {
		if raw := os.Getenv(name); raw != "" {
			value, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || value < 1 {
				return c, errors.New("invalid " + name)
			}
			*destination = value
		}
	}
	if err := c.JournalLimits.Validate(); err != nil {
		return c, err
	}
	if s := os.Getenv("SCARLETT_BID"); s != "" {
		v, e := strconv.ParseInt(s, 10, 64)
		if e != nil || v < 0 || v > 1_000_000_000 {
			return c, errors.New("invalid SCARLETT_BID")
		}
		c.Bid = v
	}
	if c.StateDir == "" {
		c.StateDir = DefaultStateDir(home)
	}
	if c.Executor == "" {
		c.Executor = ExecutorServices
	}
	if c.Prover == "" {
		c.Prover = proverFilename()
		if exe, e := os.Executable(); e == nil {
			sibling := filepath.Join(filepath.Dir(exe), proverFilename())
			if info, e := os.Stat(sibling); e == nil && executableFile(info) {
				c.Prover = sibling
			}
		}
	}
	if c.Executor != ExecutorServices {
		return c, errors.New("SCARLETT_EXECUTOR must be services")
	}
	c.XSession = os.Getenv("SCARLETT_X_SESSION")
	c.RedditSession = os.Getenv("SCARLETT_REDDIT_SESSION")
	c.XPacingMode = strings.TrimSpace(os.Getenv("SCARLETT_X_PACING_MODE"))
	if c.XPacingMode == "" {
		c.XPacingMode = "conservative"
	}
	if c.XPacingMode != "conservative" && c.XPacingMode != "quota_budget" {
		return c, errors.New("invalid SCARLETT_X_PACING_MODE")
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SCARLETT_X_RELAY"))) {
	case "", "1", "true", "on", "yes":
	default:
		return c, errors.New("invalid SCARLETT_X_RELAY; MPC proof mode is retired")
	}
	if s := os.Getenv("SCARLETT_X_REFRESH_SECONDS"); s != "" {
		v, e := strconv.Atoi(s)
		if e != nil || v < 60 || v > 86400 {
			return c, errors.New("invalid SCARLETT_X_REFRESH_SECONDS")
		}
		c.XRefresh = time.Duration(v) * time.Second
	}
	c.AccountsFile = os.Getenv("SCARLETT_ACCOUNTS_FILE")
	c.AccountsRequired = c.AccountsFile != ""
	if c.AccountsFile == "" {
		c.AccountsFile = filepath.Join(c.StateDir, "accounts.json")
	}
	c.Services = strings.Split(os.Getenv("SCARLETT_SERVICES"), ",")
	c.XConcurrency, c.RedditConcurrency, c.XAccountConcurrency, c.WebConcurrency = 1, 1, 32, 4
	for _, route := range []struct {
		service, env, name string
		dest               **WebProxy
	}{
		{"web", "SCARLETT_WEB_EGRESS_PROXY", "web-egress-proxy", &c.WebEgressProxy},
		{"x_read", "SCARLETT_X_EGRESS_PROXY", "x-egress-proxy", &c.XEgressProxy},
		{"reddit_read", "SCARLETT_REDDIT_EGRESS_PROXY", "reddit-egress-proxy", &c.RedditEgressProxy},
	} {
		proxy, err := loadProxyPair(c.StateDir, route.service, route.env, route.name)
		if err != nil {
			return c, errors.New("invalid " + route.env + " proxy settings")
		}
		*route.dest = proxy
	}
	concurrency := map[string]*int{"SCARLETT_X_CONCURRENCY": &c.XConcurrency, "SCARLETT_REDDIT_CONCURRENCY": &c.RedditConcurrency, "SCARLETT_X_ACCOUNT_CONCURRENCY": &c.XAccountConcurrency, "SCARLETT_WEB_CONCURRENCY": &c.WebConcurrency}
	if strings.ToLower(strings.TrimSpace(os.Getenv("SCARLETT_WEB_CONCURRENCY"))) == "auto" {
		c.WebConcurrencyAuto, c.WebConcurrency = true, WebAutoMax
		delete(concurrency, "SCARLETT_WEB_CONCURRENCY")
	}
	for name, destination := range concurrency {
		if value := os.Getenv(name); value != "" {
			n, e := strconv.Atoi(value)
			if e != nil || n < 1 || n > 32 {
				return c, errors.New("invalid service concurrency")
			}
			*destination = n
		}
	}
	if err := c.loadWebBrowser(runtime.GOOS); err != nil {
		return c, err
	}
	if err := c.loadWebSolvers(); err != nil {
		return c, err
	}
	if s := os.Getenv("SCARLETT_INFERENCE_TIMEOUT_SECONDS"); s != "" {
		v, e := strconv.Atoi(s)
		if e != nil || v < 1 || v > 300 {
			return c, errors.New("invalid inference timeout")
		}
		c.InferenceTimeout = time.Duration(v) * time.Second
	}
	if s := os.Getenv("SCARLETT_MAX_INPUT_BYTES"); s != "" {
		v, e := strconv.Atoi(s)
		if e != nil || v < 1 || v > 65536 {
			return c, errors.New("invalid max input bytes")
		}
		c.MaxInputBytes = v
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	if c.JournalLimits != (attempts.Limits{}) {
		if err := c.JournalLimits.Validate(); err != nil {
			return err
		}
	}
	if c.Profile == "" || strings.ContainsAny(c.Profile, " \n\r\t") || len(c.Profile) > 128 {
		return errors.New("SCARLETT_PROFILE required")
	}
	if c.LocalFixture && c.Profile != "local-fixture" {
		return errors.New("local fixture requires local-fixture profile")
	}
	if c.LocalFixture && (c.NodeID == "" || strings.ContainsAny(c.NodeID, " \n\r\t") || len(c.Credential) < 32) {
		return errors.New("local fixture requires SCARLETT_NODE_ID and SCARLETT_CREDENTIAL (at least 32 characters)")
	}
	if c.Executor != ExecutorServices {
		return errors.New("SCARLETT_EXECUTOR must be services")
	}
	if c.LocalFixture && (c.Coordinator != "http://host.docker.internal:8091" || c.Verifier != "verifier:7047") {
		return errors.New("local fixture requires pinned Docker services")
	}
	if c.InferenceTimeout < time.Second || c.InferenceTimeout > 300*time.Second || c.MaxInputBytes < 1 || c.MaxInputBytes > 65536 {
		return errors.New("invalid limits")
	}
	u, e := url.Parse(c.Coordinator)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return errors.New("SCARLETT_COORDINATOR must be an origin")
	}
	if u.Scheme != "https" && !(c.LocalFixture && u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "host.docker.internal" || net.ParseIP(u.Hostname()) != nil && net.ParseIP(u.Hostname()).IsLoopback())) {
		return errors.New("SCARLETT_COORDINATOR must be HTTPS or explicit local fixture HTTP")
	}
	if c.CoordinatorCA != "" && (!filepath.IsAbs(c.CoordinatorCA) || u.Scheme != "https") {
		return errors.New("SCARLETT_COORDINATOR_CA_FILE requires an absolute path and HTTPS")
	}
	if c.StateDir == "" || !filepath.IsAbs(c.StateDir) {
		return errors.New("state directory must be absolute")
	}
	if c.XPacingMode != "" && c.XPacingMode != "conservative" && c.XPacingMode != "quota_budget" {
		return errors.New("invalid SCARLETT_X_PACING_MODE")
	}
	if len(c.Services) < 1 || len(c.Services) > 3 || c.XAccountConcurrency < 0 || c.XAccountConcurrency > 32 || c.WebConcurrency < 0 || c.WebConcurrency > 32 {
		return errors.New("invalid independent service configuration")
	}
	seen := map[string]bool{}
	for _, kind := range c.Services {
		if (kind != "x_read" && kind != "reddit_read" && kind != "web") || seen[kind] {
			return errors.New("SCARLETT_SERVICES must select one or more of x_read, reddit_read and web")
		}
		seen[kind] = true
	}
	if seen["x_read"] && (c.XConcurrency < 1 || c.XConcurrency > 32) {
		return errors.New("invalid independent service configuration")
	}
	if seen["reddit_read"] && (c.RedditConcurrency < 1 || c.RedditConcurrency > 32) {
		return errors.New("invalid independent service configuration")
	}
	if seen["web"] && c.WebConcurrency < 1 || c.WebConcurrencyAuto && c.WebConcurrency != WebAutoMax {
		return errors.New("invalid independent service configuration")
	}
	if c.WebEgressProxy != nil && !c.WebEgressProxy.valid() {
		return errors.New("invalid SCARLETT_WEB_EGRESS_PROXY")
	}
	if c.XEgressProxy != nil && !c.XEgressProxy.valid() {
		return errors.New("invalid SCARLETT_X_EGRESS_PROXY")
	}
	if c.XEgressProxy != nil && !seen["x_read"] {
		return errors.New("SCARLETT_X_EGRESS_PROXY requires x_read in SCARLETT_SERVICES")
	}
	if c.RedditEgressProxy != nil && !c.RedditEgressProxy.valid() {
		return errors.New("invalid SCARLETT_REDDIT_EGRESS_PROXY")
	}
	if c.RedditEgressProxy != nil && !seen["reddit_read"] {
		return errors.New("SCARLETT_REDDIT_EGRESS_PROXY requires reddit_read in SCARLETT_SERVICES")
	}
	if c.WebBrowserConcurrency < 0 || c.WebBrowserConcurrency > MaxWebBrowserConcurrency || c.WebBrowser && c.WebBrowserConcurrency > c.WebConcurrency || c.WebBrowserIdle != 0 && (c.WebBrowserIdle < 30*time.Second || c.WebBrowserIdle > time.Hour) {
		return errors.New("invalid web browser configuration")
	}
	if c.WebSolvers != nil && (!c.WebBrowser || !c.WebSolvers.valid()) {
		return errors.New("invalid web solver configuration")
	}
	if c.AccountsRequired && c.AccountsFile == "" || !filepath.IsAbs(c.AccountsFile) && c.AccountsFile != "" {
		return errors.New("accounts file must be absolute")
	}
	if c.AccountsFile == "" && (seen["x_read"] && !filepath.IsAbs(c.XSession) || seen["reddit_read"] && !filepath.IsAbs(c.RedditSession)) {
		return errors.New("services need absolute local credential paths")
	}
	if c.VerifierCA != "" && !filepath.IsAbs(c.VerifierCA) {
		return errors.New("SCARLETT_VERIFIER_CA_FILE must be absolute")
	}
	if c.VerifierPlaintextFixture && (!c.LocalFixture || c.Verifier != "verifier:7047" || c.VerifierCA != "") {
		return errors.New("plaintext verifier is restricted to the explicit unpaid Docker fixture")
	}
	host, port, e := net.SplitHostPort(c.Verifier)
	number, portErr := strconv.Atoi(port)
	validHost := host != "" && len(host) <= 253
	if net.ParseIP(host) == nil {
		for _, r := range host {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
				validHost = false
			}
		}
	}
	if e != nil || !validHost || portErr != nil || number < 1 || number > 65535 {
		return errors.New("SCARLETT_VERIFIER must be host:port")
	}
	if c.Prover == "" {
		return errors.New("SCARLETT_PROVER required")
	}
	return nil
}

func WebBrowserDefault(goos string) bool { return goos != "windows" }

func (c *Config) loadWebBrowser(goos string) error {
	c.WebBrowser = WebBrowserDefault(goos)
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SCARLETT_WEB_BROWSER"))) {
	case "":
	case "on", "1", "true":
		c.WebBrowser = true
	case "off", "0", "false":
		c.WebBrowser = false
	default:
		return errors.New("invalid SCARLETT_WEB_BROWSER; use on or off")
	}
	c.WebBrowser = c.WebBrowser && c.Enabled("web")
	if value := os.Getenv("SCARLETT_WEB_BROWSER_CONCURRENCY"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > MaxWebBrowserConcurrency {
			return errors.New("invalid SCARLETT_WEB_BROWSER_CONCURRENCY; use 1-16")
		}
		c.WebBrowserConcurrency = n
	}
	c.WebBrowserIdle = 120 * time.Second
	if value := os.Getenv("SCARLETT_WEB_BROWSER_IDLE_SECONDS"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 30 || n > 3600 {
			return errors.New("invalid SCARLETT_WEB_BROWSER_IDLE_SECONDS; use 30-3600")
		}
		c.WebBrowserIdle = time.Duration(n) * time.Second
	}
	return nil
}

type WebProxy struct {
	Second *WebProxy `json:"-"`

	Scheme string
	Host   string
	Port   int

	Authorization string
}

func (WebProxy) String() string   { return "web egress proxy" }
func (WebProxy) GoString() string { return "config.WebProxy{}" }

func ParseWebProxy(raw string) (*WebProxy, error) {
	return parseProxy(raw, "SCARLETT_WEB_EGRESS_PROXY", false)
}

func parseProxy(raw, setting string, allowSOCKS5 bool) (*WebProxy, error) {
	invalid := errors.New("invalid " + setting + "; use http://[user:pass@]host:port")
	if allowSOCKS5 {
		invalid = errors.New("invalid " + setting + "; use (http|socks5)://[user:pass@]host:port")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" && (!allowSOCKS5 || u.Scheme != "socks5") || u.Opaque != "" || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return nil, invalid
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || strconv.Itoa(port) != u.Port() {
		return nil, invalid
	}
	p := &WebProxy{Scheme: u.Scheme, Host: u.Hostname(), Port: port}
	if u.User != nil {
		password, _ := u.User.Password()
		if u.User.Username() == "" {
			return nil, invalid
		}
		p.Authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+password))
	}
	if webproxy.Gateway(p.Host) == webproxy.Decodo && p.Port == 7000 {
		if u.User == nil || strings.Contains(u.User.Username(), ":") || len(u.User.Username()) > 200 {
			return nil, invalid
		}
		if password, ok := u.User.Password(); !ok || password == "" || len(password) > 255 {
			return nil, invalid
		}
	}
	if p.Host != "" && webproxy.Gateway(p.Host) != "" {
		p.Host = strings.TrimSuffix(webproxy.Gateway(p.Host), ".")
	}
	if !p.valid() {
		return nil, invalid
	}
	return p, nil
}

func (p WebProxy) valid() bool {
	if p.Scheme != "" && p.Scheme != "http" && p.Scheme != "socks5" || p.Port < 1 || p.Port > 65535 || p.Host == "" || len(p.Host) > 253 || len(p.Authorization) > 4096 || strings.ContainsAny(p.Authorization, "\r\n\x00") {
		return false
	}
	if ip := net.ParseIP(p.Host); ip != nil {
		return true
	}
	for _, r := range p.Host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

func parseXProxy(raw string) (*WebProxy, error) {
	return parseProxy(raw, "SCARLETT_X_EGRESS_PROXY", true)
}

func parseRedditProxy(raw string) (*WebProxy, error) {
	return parseProxy(raw, "SCARLETT_REDDIT_EGRESS_PROXY", true)
}

func RedditEgressProxyURL(stateDir, accountID string) string {
	value, _ := AccountProxyURL(stateDir, "reddit_read", accountID)
	return value
}

func XEgressProxyURL(stateDir string, accountID ...string) string {
	id := ""
	if len(accountID) == 1 {
		id = accountID[0]
	}
	if id == "" {
		p, _ := loadProxyPair(stateDir, "x_read", "SCARLETT_X_EGRESS_PROXY", "x-egress-proxy")
		return p.URL()
	}
	value, _ := AccountProxyURL(stateDir, "x_read", id)
	return value
}

func readPrivateProxy(stateDir, name string) (string, error) {
	if stateDir == "" || name == "" {
		return "", nil
	}
	file, err := localfs.OpenPrivate(filepath.Join(stateDir, name))
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(raw) > 4096 {
		return "", errors.New("unreadable proxy file")
	}
	text := strings.TrimSuffix(string(raw), "\n")
	if strings.ContainsAny(text, "\r\n") {
		return "", errors.New("invalid proxy file")
	}
	return text, nil
}

func (p *WebProxy) URL() string {
	if p == nil {
		return ""
	}
	scheme := p.Scheme
	if scheme == "" {
		scheme = "http"
	}
	u := &url.URL{Scheme: scheme, Host: net.JoinHostPort(p.Host, strconv.Itoa(p.Port))}
	if p.Authorization != "" {
		if encoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(p.Authorization, "Basic ")); err == nil {
			user, pw, _ := strings.Cut(string(encoded), ":")
			u.User = url.UserPassword(user, pw)
		}
	}
	return u.String()
}

func (p *WebProxy) ForAccount(accountID string) *WebProxy {
	return p.accountRoute(accountID, 'x')
}

func (p *WebProxy) ForRedditAccount(accountID string) *WebProxy {
	return p.accountRoute(accountID, 'r')
}

func (p *WebProxy) forNumberedAccount(accountID string, prefix byte) *WebProxy {
	if p == nil || (p.Scheme != "socks5" && p.Scheme != "http") || p.Host != "p.webshare.io" || p.Authorization == "" {
		return p
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(p.Authorization, "Basic "))
	if err != nil {
		return p
	}
	username, password, _ := strings.Cut(string(raw), ":")
	hyphen := strings.LastIndex(username, "-")
	if hyphen <= 0 {
		return p
	}
	numberedIndex := func() int {
		if len(accountID) >= 2 && len(accountID) <= 4 && accountID[0] == prefix {
			if n, err := strconv.Atoi(accountID[1:]); err == nil && n >= 1 && n <= 100 {
				return n - 1
			}
		}
		return -1
	}
	if strings.HasSuffix(strings.ToLower(username), "-rotate") {
		index := numberedIndex()
		if index < 0 {
			h := fnv.New32a()
			_, _ = h.Write([]byte(string(prefix) + "-sticky\x00" + accountID))
			index = int(h.Sum32() % 100)
		}
		username = username[:hyphen+1] + strconv.Itoa(1+index)
	} else {
		base, err := strconv.Atoi(username[hyphen+1:])
		if err != nil || base < 1 {
			return p
		}
		index := numberedIndex()
		if index < 0 {
			h := fnv.New32a()
			_, _ = h.Write([]byte(accountID))
			index = int(h.Sum32() % 100)
		}
		username = username[:hyphen+1] + strconv.Itoa(base+index)
	}
	copy := *p
	copy.Authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
	return &copy
}

func (c Config) WebEgress() string {
	if c.WebEgressProxy != nil {
		return "proxy"
	}
	return "direct"
}

func (c Config) Enabled(kind string) bool {
	for _, s := range c.Services {
		if s == kind {
			return true
		}
	}
	return false
}

func ParseSocialProxy(value string) (*WebProxy, error) { return parseXProxy(value) }
