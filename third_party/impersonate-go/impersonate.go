// Package impersonate provides an HTTP transport that presents a real
// browser's TLS ClientHello (via uTLS), so requests to endpoints that
// fingerprint the TLS handshake (JA3) — notably the login endpoints behind
// Fastly/Cloudflare/Akamai shields used by Reddit, Instagram, Facebook, X,
// TikTok, and Nextdoor — are not rejected as "non-browser" traffic.
//
// It is the shared substrate for the Social OS credential logins: a pure-Go,
// no-browser way to look like Chrome at the TLS layer. The transport is a
// drop-in http.RoundTripper, so existing clients keep using net/http.
//
// HTTP/1.1 is forced (the ALPN extension advertises only http/1.1) so we can
// reuse net/http's HTTP/1.1 stack over the uTLS connection without hand-rolling
// HTTP/2 framing. The JA3 fingerprint lives in the ClientHello's cipher/
// extension/curve ordering — which Chrome's preset preserves — not in the ALPN
// values, so forcing http/1.1 keeps the impersonation intact for these flows.
package impersonate

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// DefaultClientHello is the browser fingerprint presented by NewTransport when
// none is specified. HelloChrome_Auto tracks a recent stable Chrome.
var DefaultClientHello = utls.HelloChrome_Auto

// Options configures a transport.
type Options struct {
	// ClientHello selects the browser fingerprint. Zero value uses
	// DefaultClientHello.
	ClientHello utls.ClientHelloID
	// DialTimeout bounds the TCP dial. Default 15s.
	DialTimeout time.Duration
	// HandshakeTimeout bounds the TLS handshake. Default 15s.
	HandshakeTimeout time.Duration
	// InsecureSkipVerify disables certificate verification (testing only).
	InsecureSkipVerify bool
	// ProxyURL, when non-empty, routes every connection through an HTTP/HTTPS
	// proxy via the CONNECT method before the uTLS handshake runs over the
	// tunnel. Supports user:pass in the URL (sent as Proxy-Authorization Basic).
	// Empty means a direct connection. Required for endpoints that block
	// datacenter IPs (e.g. Reddit's login edge) when running from a datacenter
	// — point this at a residential gateway.
	ProxyURL string
}

func (o Options) clientHello() utls.ClientHelloID {
	if o.ClientHello.Client == "" {
		return DefaultClientHello
	}
	return o.ClientHello
}

// NewTransport returns an http.RoundTripper that dials TLS with a Chrome
// ClientHello. It is safe for concurrent use.
func NewTransport(opts Options) http.RoundTripper {
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 15 * time.Second
	}
	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 15 * time.Second
	}
	hello := opts.clientHello()
	dialer := &net.Dialer{Timeout: dialTimeout}

	t := &http.Transport{
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   hsTimeout,
		ExpectContinueTimeout: time.Second,
		// Residential CONNECT tunnels die quietly while the transport still
		// thinks the idle conn is reusable. Reusing them surfaces as bare EOF
		// on the next POST (e.g. Reddit /api/comment). Prefer a fresh dial when
		// proxying — slower, but avoids silent write failures.
		DisableKeepAlives: strings.TrimSpace(opts.ProxyURL) != "",
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("impersonate: split host %q: %w", addr, err)
			}
			rawConn, err := dialViaProxy(ctx, dialer, network, addr, opts.ProxyURL)
			if err != nil {
				return nil, err
			}
			cfg := &utls.Config{
				ServerName:         host,
				InsecureSkipVerify: opts.InsecureSkipVerify,
			}
			uconn := utls.UClient(rawConn, cfg, utls.HelloCustom)
			spec, err := utls.UTLSIdToSpec(hello)
			if err != nil {
				rawConn.Close()
				return nil, fmt.Errorf("impersonate: load hello spec: %w", err)
			}
			// Advertise only http/1.1 so net/http uses its HTTP/1.1 stack over
			// this conn; the JA3 fingerprint (cipher/extension/curve ordering)
			// is unaffected by the ALPN values.
			for _, ext := range spec.Extensions {
				if alpn, ok := ext.(*utls.ALPNExtension); ok {
					alpn.AlpnProtocols = []string{"http/1.1"}
				}
			}
			if err := uconn.ApplyPreset(&spec); err != nil {
				rawConn.Close()
				return nil, fmt.Errorf("impersonate: apply preset: %w", err)
			}
			if dl, ok := ctx.Deadline(); ok {
				_ = uconn.SetDeadline(dl)
			} else {
				_ = uconn.SetDeadline(time.Now().Add(hsTimeout))
			}
			if err := uconn.HandshakeContext(ctx); err != nil {
				rawConn.Close()
				return nil, fmt.Errorf("impersonate: tls handshake: %w", err)
			}
			_ = uconn.SetDeadline(time.Time{})
			return uconn, nil
		},
	}
	return t
}

// dialViaProxy dials addr directly when proxyURL is empty, otherwise dials the
// proxy and issues an HTTP CONNECT to tunnel to addr. The returned conn is the
// raw (pre-TLS) connection to addr; the caller runs the uTLS handshake over it,
// so the JA3 fingerprint presented to the target is unchanged by the proxy.
func dialViaProxy(ctx context.Context, dialer *net.Dialer, network, addr, proxyURL string) (net.Conn, error) {
	if proxyURL == "" {
		return dialer.DialContext(ctx, network, addr)
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("impersonate: parse proxy url: %w", err)
	}
	proxyHost := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			proxyHost = net.JoinHostPort(u.Hostname(), "443")
		} else {
			proxyHost = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	conn, err := dialer.DialContext(ctx, "tcp", proxyHost)
	if err != nil {
		return nil, fmt.Errorf("impersonate: dial proxy: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: addr},
		Host:   addr,
		Header: make(http.Header),
	}
	if u.User != nil {
		pass, _ := u.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pass))
		req.Header.Set("Proxy-Authorization", "Basic "+cred)
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("impersonate: write CONNECT: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("impersonate: read CONNECT response: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("impersonate: proxy CONNECT to %s failed: %s", addr, resp.Status)
	}
	// Clear the deadline; the caller manages handshake/request deadlines.
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// NewClient returns an *http.Client using a Chrome-impersonating transport.
// jar may be nil. timeout <= 0 means no client-level timeout (per-request
// context deadlines still apply).
func NewClient(opts Options, jar http.CookieJar, timeout time.Duration) *http.Client {
	c := &http.Client{Transport: NewTransport(opts), Jar: jar}
	if timeout > 0 {
		c.Timeout = timeout
	}
	return c
}

// compile-time assurance that a stdlib *tls.Conn is not accidentally required.
var _ = tls.VersionTLS13
