package config

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/teslashibe/scarlett-node/internal/localfs"
)

var SolverProviders = []string{"capmonster", "capsolver", "2captcha"}

const (
	maxSolverKeyFile = 4096

	DefaultSolverMaxUSDPerDay = 1.0

	DefaultSolverMaxSolvesPerFetch = 2
)

type WebSolvers struct {
	Providers []string
	keys      map[string]string

	MaxSolvesPerFetch int

	MaxMicroUSDPerDay int64

	Experimental bool
}

func (WebSolvers) String() string   { return "web solvers [redacted]" }
func (WebSolvers) GoString() string { return "config.WebSolvers{}" }

func (s *WebSolvers) Key(provider string) string {
	if s == nil {
		return ""
	}
	return s.keys[provider]
}

func NewWebSolvers(keys map[string]string, maxSolvesPerFetch int, maxMicroUSDPerDay int64, experimental bool) (*WebSolvers, error) {
	s := &WebSolvers{keys: map[string]string{}, MaxSolvesPerFetch: maxSolvesPerFetch, MaxMicroUSDPerDay: maxMicroUSDPerDay, Experimental: experimental}
	for _, name := range SolverProviders {
		if key, ok := keys[name]; ok {
			if !validSolverKey(key) {
				return nil, errors.New("invalid web solver key for " + name)
			}
			s.keys[name] = key
			s.Providers = append(s.Providers, name)
		}
	}
	for name := range keys {
		if !slices.Contains(SolverProviders, name) {
			return nil, errors.New("unknown web solver provider")
		}
	}
	if !s.valid() {
		return nil, errors.New("invalid web solver configuration")
	}
	return s, nil
}

func (s *WebSolvers) valid() bool {
	if s == nil || len(s.Providers) == 0 || len(s.Providers) != len(s.keys) || s.MaxSolvesPerFetch < 1 || s.MaxSolvesPerFetch > 4 ||
		s.MaxMicroUSDPerDay < 1 || s.MaxMicroUSDPerDay > 1_000_000_000 {
		return false
	}
	for _, name := range s.Providers {
		if !validSolverKey(s.keys[name]) {
			return false
		}
	}
	return true
}

func solverEnvName(provider string) string {
	return "SCARLETT_WEB_SOLVER_" + strings.ToUpper(provider) + "_KEY_FILE"
}

func SolverKeyFileEnv(provider string) string { return solverEnvName(provider) }

func solverSettings() []string {
	names := []string{"SCARLETT_WEB_SOLVERS", "SCARLETT_WEB_SOLVER_MAX_SOLVES_PER_FETCH", "SCARLETT_WEB_SOLVER_MAX_USD_PER_DAY", "SCARLETT_WEB_SOLVER_EXPERIMENTAL"}
	for _, p := range SolverProviders {
		names = append(names, solverEnvName(p))
	}
	return names
}

func anySolverSetting() bool {
	for _, name := range solverSettings() {
		if os.Getenv(name) != "" {
			return true
		}
	}
	return false
}

func (c *Config) loadWebSolvers() error {
	raw := strings.TrimSpace(os.Getenv("SCARLETT_WEB_SOLVERS"))
	if raw == "" || strings.EqualFold(raw, "off") || raw == "0" {
		for _, name := range solverSettings()[1:] {
			if os.Getenv(name) != "" {
				return errors.New(name + " requires SCARLETT_WEB_SOLVERS")
			}
		}
		return nil
	}
	if !c.WebBrowser {
		return errors.New("SCARLETT_WEB_SOLVERS requires the web browser tier (web in SCARLETT_SERVICES and SCARLETT_WEB_BROWSER on)")
	}
	keys := map[string]string{}
	for _, part := range strings.Split(raw, ",") {
		name := strings.ToLower(strings.TrimSpace(part))
		if name == "twocaptcha" {
			name = "2captcha"
		}
		if !slices.Contains(SolverProviders, name) {
			return errors.New("invalid SCARLETT_WEB_SOLVERS; use a comma list of capmonster, capsolver and 2captcha")
		}
		if _, seen := keys[name]; seen {
			return errors.New("invalid SCARLETT_WEB_SOLVERS; a provider is listed twice")
		}
		key, err := readSolverKey(solverEnvName(name))
		if err != nil {
			return err
		}
		keys[name] = key
	}
	for _, name := range SolverProviders {
		if _, listed := keys[name]; !listed && os.Getenv(solverEnvName(name)) != "" {
			return errors.New(solverEnvName(name) + " is set but " + name + " is not in SCARLETT_WEB_SOLVERS")
		}
	}
	solves := DefaultSolverMaxSolvesPerFetch
	if value := os.Getenv("SCARLETT_WEB_SOLVER_MAX_SOLVES_PER_FETCH"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 4 {
			return errors.New("invalid SCARLETT_WEB_SOLVER_MAX_SOLVES_PER_FETCH; use 1-4")
		}
		solves = n
	}
	micro := int64(DefaultSolverMaxUSDPerDay * 1e6)
	if value := os.Getenv("SCARLETT_WEB_SOLVER_MAX_USD_PER_DAY"); value != "" {
		n, ok := parseMicroUSD(value)
		if !ok || n < 1 || n > 1_000_000_000 {
			return errors.New("invalid SCARLETT_WEB_SOLVER_MAX_USD_PER_DAY; use 0.000001-1000")
		}
		micro = n
	}
	experimental := false
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SCARLETT_WEB_SOLVER_EXPERIMENTAL"))) {
	case "", "off", "0", "false":
	case "on", "1", "true":
		experimental = true
	default:
		return errors.New("invalid SCARLETT_WEB_SOLVER_EXPERIMENTAL; use on or off")
	}
	solvers, err := NewWebSolvers(keys, solves, micro, experimental)
	if err != nil {
		return err
	}
	c.WebSolvers = solvers
	return nil
}

func readSolverKey(env string) (string, error) {
	path := os.Getenv(env)
	if path == "" {
		return "", errors.New(env + " is required for a listed solver")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New(env + " must be a clean absolute path")
	}
	f, err := localfs.OpenPrivateInherited(path)
	if err != nil {
		return "", errors.New(env + " must name a private regular file (mode 0600) readable by this user")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxSolverKeyFile+1))
	if err != nil || len(raw) > maxSolverKeyFile {
		return "", errors.New(env + " is unreadable or larger than 4 KiB")
	}
	key := strings.TrimSpace(string(raw))
	if !validSolverKey(key) {
		return "", errors.New(env + " must hold one key of 8-256 printable characters without spaces")
	}
	return key, nil
}

func validSolverKey(key string) bool {
	if len(key) < 8 || len(key) > 256 {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] <= ' ' || key[i] > '~' {
			return false
		}
	}
	return true
}

func parseMicroUSD(s string) (int64, bool) {
	whole, frac, _ := strings.Cut(s, ".")
	if whole == "" && frac == "" || len(frac) > 6 || len(whole) > 4 {
		return 0, false
	}
	for _, part := range []string{whole, frac} {
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return 0, false
			}
		}
	}
	w := int64(0)
	if whole != "" {
		w, _ = strconv.ParseInt(whole, 10, 64)
	}
	f := int64(0)
	if frac != "" {
		f, _ = strconv.ParseInt(frac+strings.Repeat("0", 6-len(frac)), 10, 64)
	}
	return w*1_000_000 + f, true
}
