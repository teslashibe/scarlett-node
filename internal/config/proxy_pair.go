package config

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/teslashibe/scarlett-node/internal/localfs"
	"github.com/teslashibe/scarlett-node/internal/webproxy"
)

var errPair = errors.New("invalid private proxy settings")

func ReadProxyPair(dir, name string) (string, string, error) {
	first, err := readPrivateProxy(dir, name)
	if err != nil {
		return "", "", errPair
	}
	extra, err := readPrivateProxy(dir, name+".second")
	if err != nil {
		return "", "", errPair
	}
	if extra == "" {
		return first, "", nil
	}
	binding, second, ok := strings.Cut(extra, " ")
	if !ok || first == "" || second == "" || binding != fmt.Sprintf("%x", sha256.Sum256([]byte(first))) {
		return "", "", errPair
	}
	return first, second, nil
}

func WriteProxyPair(dir, name, first, second string) error {
	path := filepath.Join(dir, name)
	prior, err := readPrivateProxy(dir, name+".second")
	if err != nil {
		return errPair
	}
	extra := ""
	if second != "" {
		if first == "" {
			return errPair
		}
		extra = fmt.Sprintf("%x %s", sha256.Sum256([]byte(first)), second)
	}
	if len(first) > 4096 || len(extra) > 4096 || strings.ContainsAny(first+extra, "\x00\r\n") {
		return errPair
	}
	if prior != extra {
		if err = localfs.WriteAtomic(path+".second", []byte(extra), true); err != nil {
			return errPair
		}
	}
	if err = localfs.WriteAtomic(path, []byte(first), true); err != nil {
		if prior != extra {
			_ = localfs.WriteAtomic(path+".second", []byte(prior), true)
		}
		return errPair
	}
	return nil
}

func ProxyPair(service, first, second string) (*WebProxy, error) {
	if first == "" && second == "" {
		return nil, nil
	}
	if first == "" || len(first) > 4096 || len(second) > 4031 || strings.ContainsAny(first+second, "\r\n\x00") {
		return nil, errPair
	}
	parse := parseXProxy
	switch service {
	case "web":
		parse = ParseWebProxy
	case "reddit_read":
		parse = parseRedditProxy
	case "x_read":
	default:
		return nil, errPair
	}
	p, err := parse(first)
	if err != nil {
		return nil, err
	}
	if second == "" {
		return p, nil
	}
	q, err := parse(second)
	if err != nil {
		return nil, err
	}
	a, b := webproxy.Gateway(p.Host), webproxy.Gateway(q.Host)
	if a == "" || b == "" || a == b {
		return nil, errPair
	}
	p.Second = q
	return p, nil
}

func loadProxyPair(dir, service, env, name string) (*WebProxy, error) {
	first, second := os.Getenv(env), os.Getenv(env+"_SECOND")
	if first == "" && second == "" {
		var err error
		first, second, err = ReadProxyPair(dir, name)
		if err != nil {
			return nil, errPair
		}
	}
	return ProxyPair(service, first, second)
}

func AccountProxyURL(dir, service, id string) (string, error) {
	switch service {
	case "x_read":
		p, err := loadProxyPair(dir, service, "SCARLETT_X_EGRESS_PROXY", "x-egress-proxy")
		if err != nil {
			return "", errPair
		}
		return p.ForAccount(id).URL(), nil
	case "reddit_read":
		p, err := loadProxyPair(dir, service, "SCARLETT_REDDIT_EGRESS_PROXY", "reddit-egress-proxy")
		if err != nil {
			return "", errPair
		}
		return p.ForRedditAccount(id).URL(), nil
	}
	return "", errPair
}

func (p *WebProxy) accountRoute(id string, prefix byte) *WebProxy {
	if p == nil {
		return nil
	}
	if p.Second != nil {

		alternate := sha256.Sum256([]byte(id))[0]&1 != 0
		if len(id) > 1 && id[0] == prefix {
			if n, err := strconv.Atoi(id[1:]); err == nil && n > 0 {
				alternate = n%2 == 0
			}
		}
		if alternate {
			p = p.Second
		}
	}
	if webproxy.Gateway(p.Host) != webproxy.Decodo || p.Port != 7000 || id == "" {
		return p.forNumberedAccount(id, prefix)
	}
	u, err := url.Parse(p.URL())
	if err != nil || u.User == nil {
		return p
	}
	user := u.User.Username()

	if strings.Contains(strings.ToLower(user), "-session-") {
		return p
	}
	password, _ := u.User.Password()
	digest := sha256.Sum256([]byte(string(prefix) + "\x00" + id))
	session := fmt.Sprintf("%x", digest[:6])
	user = user + "-session-" + session
	copy := *p
	copy.Second = nil
	copy.Authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
	return &copy
}
