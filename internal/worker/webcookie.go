package worker

import (
	"net/url"
	"sort"
	"strings"
	"time"
)

type BrowserCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	Path     string  `json:"path"`
	Expires  float64 `json:"expires"`
	Secure   bool    `json:"secure"`
	HTTPOnly bool    `json:"http_only"`
}

func (BrowserCookie) String() string   { return "browser cookie [redacted]" }
func (BrowserCookie) GoString() string { return "worker.BrowserCookie{}" }

const (
	maxCookieHeaderBytes = 4096
	maxCookiePairs       = 50
	maxCookieNameBytes   = 256
)

var clearanceCookieNames = map[string]bool{
	"cf_clearance": true, "__cf_bm": true, "_cfuvid": true, "datadome": true,
	"_abck": true, "bm_sz": true, "ak_bmsc": true, "bm_sv": true, "bm_s": true, "bm_so": true, "bm_sc": true, "bm_lso": true, "bm_mi": true,
	"sbsd": true, "sbsd_o": true, "sec_cpt": true, "pxcts": true, "reese84": true, "___utmvc": true, "aws-waf-token": true,
	"KP_UIDz": true, "KP_UIDz-ssn": true, "tkrm_alpekz_s1.3": true, "tkrm_alpekz_s1.3-ssn": true,
}

var clearanceCookiePrefixes = []string{"_px", "incap_ses_", "visid_incap_", "nlbi_", "incap_sh_"}

func ClearanceCookie(name string) bool {
	if !validCookieName(name) {
		return false
	}
	if clearanceCookieNames[name] {
		return true
	}
	for _, prefix := range clearanceCookiePrefixes {
		if len(name) > len(prefix) && strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func ValidCookie(header string) bool {
	if len(header) < 1 || len(header) > maxCookieHeaderBytes {
		return false
	}
	pairs := strings.Split(header, "; ")
	if len(pairs) > maxCookiePairs {
		return false
	}
	for _, pair := range pairs {
		name, value, ok := strings.Cut(pair, "=")
		if !ok || !validCookieName(name) || !validCookieValue(value) {
			return false
		}
	}
	return true
}

func validCookieName(name string) bool {
	if len(name) < 1 || len(name) > maxCookieNameBytes {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || digit(c) || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

func validCookieValue(value string) bool {
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == ',' || c == ';' || c == '\\' {
			return false
		}
	}
	return true
}

func CookieHeader(cookies []BrowserCookie, hopURL string, now time.Time) string {
	u, err := url.Parse(hopURL)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	type candidate struct {
		pair string
		path int
	}
	matched := []candidate{}
	for _, c := range cookies {
		cookiePath := c.Path
		if cookiePath == "" {
			cookiePath = "/"
		}
		if !ClearanceCookie(c.Name) || !validCookieValue(c.Value) || c.Secure && u.Scheme != "https" || !cookieDomainMatch(host, c.Domain) || !cookiePathMatch(path, cookiePath) {
			continue
		}
		if c.Expires >= 0 && !time.UnixMilli(int64(c.Expires*1000)).After(now) {
			continue
		}
		matched = append(matched, candidate{c.Name + "=" + c.Value, len(cookiePath)})
	}
	sort.SliceStable(matched, func(i, j int) bool { return matched[i].path > matched[j].path })
	out := []string{}
	size := 0
	for _, m := range matched {
		if len(out) == maxCookiePairs {
			break
		}
		added := len(m.pair)
		if len(out) > 0 {
			added += 2
		}
		if size+added > maxCookieHeaderBytes {
			continue
		}
		out = append(out, m.pair)
		size += added
	}
	return strings.Join(out, "; ")
}

func cookieDomainMatch(host, domain string) bool {
	domain = strings.ToLower(domain)
	if trimmed, ok := strings.CutPrefix(domain, "."); ok {
		return trimmed != "" && (host == trimmed || strings.HasSuffix(host, "."+trimmed))
	}
	return domain != "" && host == domain
}

func cookiePathMatch(requestPath, cookiePath string) bool {
	if requestPath == cookiePath {
		return true
	}
	if !strings.HasPrefix(requestPath, cookiePath) {
		return false
	}
	return strings.HasSuffix(cookiePath, "/") || requestPath[len(cookiePath)] == '/'
}
