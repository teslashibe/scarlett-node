package worker

import (
	"net/http"
	"net/url"

	"github.com/teslashibe/scarlett-node/internal/config"
)

func validStoredProxy(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https" || u.Scheme == "socks5") && u.Host != ""
}

type xProxyInput struct {
	Scheme        string `json:"scheme,omitempty"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Authorization string `json:"authorization,omitempty"`
}

func xProxyFor(p *config.WebProxy, accountID string) *xProxyInput {
	if p == nil {
		return nil
	}
	p = p.ForAccount(accountID)
	return &xProxyInput{Scheme: p.Scheme, Host: p.Host, Port: p.Port, Authorization: p.Authorization}
}

func xEgressTransport(p *config.WebProxy, accountID string) http.RoundTripper {
	if p == nil {
		return nil
	}
	u, err := url.Parse(p.ForAccount(accountID).URL())
	if err != nil || u.Host == "" {
		return nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(u)
	return transport
}
