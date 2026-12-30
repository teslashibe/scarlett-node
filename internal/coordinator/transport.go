package coordinator

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	HTTP2PingAfter   = 10 * time.Second
	HTTP2PingTimeout = 5 * time.Second
)

type coordinatorTransport struct {
	mu      sync.Mutex
	current atomic.Pointer[http.Transport]
}

func newCoordinatorTransport(tlsConfig *tls.Config) *coordinatorTransport {
	base := http.DefaultTransport.(*http.Transport).Clone()
	if tlsConfig != nil {
		base.TLSClientConfig = tlsConfig
	}
	base.HTTP2 = &http.HTTP2Config{SendPingTimeout: HTTP2PingAfter, PingTimeout: HTTP2PingTimeout}
	t := &coordinatorTransport{}
	t.current.Store(base)
	return t
}

func (t *coordinatorTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return t.current.Load().RoundTrip(r)
}

func (t *coordinatorTransport) CloseIdleConnections() { t.current.Load().CloseIdleConnections() }

func (t *coordinatorTransport) reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	old := t.current.Load()
	t.current.Store(old.Clone())
	old.CloseIdleConnections()
}

func (c *Client) ResetConnections() {
	if c == nil || c.HTTP == nil {
		return
	}
	if t, ok := c.HTTP.Transport.(*coordinatorTransport); ok {
		t.reset()
		return
	}
	c.HTTP.CloseIdleConnections()
}

var ErrUnavailable = errors.New("coordinator unavailable")

type TransportError struct {
	Class string
	err   error
}

func (e *TransportError) Error() string        { return "coordinator unavailable (" + e.Class + ")" }
func (e *TransportError) Is(target error) bool { return target == ErrUnavailable }
func (e *TransportError) Unwrap() error        { return e.err }

func transportError(err error) error {
	return &TransportError{Class: transportClass(err), err: err}
}

func transportClass(err error) string {
	var dns *net.DNSError
	var verification *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var timeout net.Error
	text := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &dns):
		return "dns"
	case errors.As(err, &verification), errors.As(err, &record), errors.As(err, &alert), errors.As(err, &authority), errors.As(err, &hostname), errors.As(err, &invalid), strings.Contains(text, "tls:"):
		return "tls"
	case strings.Contains(text, "client connection lost"):
		return "connection_lost"
	case errors.Is(err, syscall.ECONNREFUSED), strings.Contains(text, "refused"):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE), strings.Contains(text, "reset by peer"), strings.Contains(text, "forcibly closed"):
		return "reset"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), strings.Contains(text, "unreachable"):
		return "unreachable"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	case strings.Contains(text, "http2:"):
		return "http2"
	}
	return "network"
}

func ErrorClass(err error) string {
	var transport *TransportError
	var status *StatusError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &transport):
		return transport.Class
	case errors.As(err, &status) && status.Code != "":
		return status.Code
	case errors.As(err, &status):
		return "http_" + strconv.Itoa(status.Status)
	case errors.Is(err, ErrInvalidResponse):
		return "invalid_response"
	}
	return "error"
}

type Stats struct {
	Connections int64

	RTT time.Duration

	AvailabilityPosts, Goodbyes, Rejections int64
}

type clientStats struct {
	connections, rtt                        atomic.Int64
	availabilityPosts, goodbyes, rejections atomic.Int64
}

func (c *Client) Stats() Stats {
	if c == nil || c.stats == nil {
		return Stats{}
	}
	return Stats{Connections: c.stats.connections.Load(), RTT: time.Duration(c.stats.rtt.Load()),
		AvailabilityPosts: c.stats.availabilityPosts.Load(), Goodbyes: c.stats.goodbyes.Load(), Rejections: c.stats.rejections.Load()}
}

var monotonic = time.Now()

func (c *Client) traced(ctx context.Context, held bool) context.Context {
	if c.stats == nil {
		return ctx
	}
	stats := c.stats
	var wrote atomic.Int64
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if !info.Reused {
			stats.connections.Add(1)
		}
	}}
	if !held {
		trace.WroteRequest = func(httptrace.WroteRequestInfo) { wrote.Store(int64(time.Since(monotonic))) }
		trace.GotFirstResponseByte = func() {
			if at := wrote.Load(); at != 0 {
				stats.rtt.Store(int64(time.Since(monotonic)) - at)
			}
		}
	}
	return httptrace.WithClientTrace(ctx, trace)
}
