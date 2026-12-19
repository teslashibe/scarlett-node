package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// xLoginForwardProxy is a loopback-only HTTP proxy for Chromium, which does
// not accept SOCKS5 proxy credentials. It forwards CONNECT tunnels through
// the account's authenticated sticky SOCKS5 endpoint. The node owns its whole
// lifetime and never writes its address or the upstream credentials to disk.
type xLoginForwardProxy struct {
	url    string
	server *http.Server
	ln     net.Listener
	dial   proxy.Dialer
	wg     sync.WaitGroup
}

func startXLoginForwardProxy(raw string) (string, io.Closer, error) {
	if raw == "" {
		return "", nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "socks5" || u.Host == "" {
		return raw, nil, nil
	}
	auth := (*proxy.Auth)(nil)
	if u.User != nil {
		password, _ := u.User.Password()
		auth = &proxy.Auth{User: u.User.Username(), Password: password}
	}
	dialer, err := proxy.SOCKS5("tcp", u.Host, auth, proxy.Direct)
	if err != nil {
		return "", nil, fmt.Errorf("SOCKS5 proxy unavailable")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, fmt.Errorf("loopback proxy unavailable")
	}
	p := &xLoginForwardProxy{url: "http://" + ln.Addr().String(), ln: ln, dial: dialer}
	p.server = &http.Server{Handler: http.HandlerFunc(p.serve), ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 120 * time.Second}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		_ = p.server.Serve(ln)
	}()
	return p.url, p, nil
}

func (p *xLoginForwardProxy) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := p.server.Shutdown(ctx)
	_ = p.ln.Close()
	p.wg.Wait()
	return err
}

func (p *xLoginForwardProxy) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		p.serveHTTP(w, r)
		return
	}
	target := r.Host
	if !strings.Contains(target, ":") {
		target += ":443"
	}
	upstream, err := p.dial.Dial("tcp", target)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	client, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	_ = rw.Flush()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, rw)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(rw, upstream)
		if tcp, ok := client.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
}

func (p *xLoginForwardProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return p.dial.Dial(network, address)
	}}
	r.RequestURI = ""
	r = r.Clone(r.Context())
	r.RequestURI = ""
	response, err := transport.RoundTrip(r)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, response.Body)
}
