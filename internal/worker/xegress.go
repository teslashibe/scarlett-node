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
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// xProxyInput is the X egress proxy as the prover's JSON input names it:
// the same shape as the web proxy input, so both helpers tunnel through the
// operator's HTTP CONNECT proxy. The proxy only tunnels TCP to x.com:443;
// TLS stays end to end (MPC-TLS) or is held by the verifier (relay), so the
// proxy sees no session cookie, CSRF value or response plaintext.
type xProxyInput struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Authorization string `json:"authorization,omitempty"`
}

func xProxyFor(p *config.WebProxy) *xProxyInput {
	if p == nil {
		return nil
	}
	return &xProxyInput{Host: p.Host, Port: p.Port, Authorization: p.Authorization}
}

// xEgressTransport dials every unproven X request (session validation,
// bootstrap pages, main.js) through the operator's X egress proxy. Keep-alives
// are off so each request opens its own tunnel: a rotating residential
// endpoint then assigns a new exit address to each request rather than
// pinning every read to the first connection's address.
func xEgressTransport(p *config.WebProxy) http.RoundTripper {
	if p == nil {
		return nil
	}
	u, err := url.Parse(p.URL())
	if err != nil || u.Host == "" {
		return nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(u)
	transport.DisableKeepAlives = true
	return transport
}
