package worker

import (
	"net/http"
	"net/url"

	"github.com/teslashibe/scarlett-node/internal/config"
)

// validStoredProxy accepts a saved session's proxy URL: an http or https URL
// with a host, such as the login flow recorded. It is affinity metadata only
// and never dialled by the node's proof-aware client.
func validStoredProxy(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https" || u.Scheme == "socks5") && u.Host != ""
}

// xProxyInput is the X egress proxy as the prover's JSON input names it:
// the web proxy shape plus an optional SOCKS5 scheme for sticky sessions.
// The proxy only tunnels TCP to x.com:443;
// TLS stays end to end (MPC-TLS) or is held by the verifier (relay), so the
// proxy sees no session cookie, CSRF value or response plaintext.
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

// xEgressTransport dials every unproven X request (session validation,
// bootstrap pages, main.js) through the operator's X egress proxy. Normal
// keep-alive reuse lets a warm client finish its validation and bootstrap
// without needless new tunnels or avoidable exit rotation.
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
