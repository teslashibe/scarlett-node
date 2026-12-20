package worker

import (
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/teslashibe/scarlett-node/internal/config"
)

type testSOCKS5Server struct {
	ln        net.Listener
	wantUser  string
	wantPass  string
	target    string
	mu        sync.Mutex
	seenUser  string
	seenPass  string
	seenATYP  byte
	seenHost  string
	seenPort  uint16
	authFails int
}

func startTestSOCKS5(t *testing.T, wantUser, wantPass, targetAddr string) *testSOCKS5Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testSOCKS5Server{
		ln:       ln,
		wantUser: wantUser,
		wantPass: wantPass,
		target:   targetAddr,
	}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *testSOCKS5Server) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *testSOCKS5Server) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// RFC 1928 greeting: VER(1), NMETHODS(1), METHODS(NMETHODS).
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	supportsUserPass := false
	for _, m := range methods {
		if m == 0x02 {
			supportsUserPass = true
			break
		}
	}
	if !supportsUserPass {
		_, _ = conn.Write([]byte{0x05, 0xff})
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
		return
	}

	// RFC 1929 username/password auth: VER(1)=0x01, ULEN(1), UNAME, PLEN(1), PASSWD.
	ver := make([]byte, 2)
	if _, err := io.ReadFull(conn, ver); err != nil || ver[0] != 0x01 {
		return
	}
	uname := make([]byte, int(ver[1]))
	if _, err := io.ReadFull(conn, uname); err != nil {
		return
	}
	plen := make([]byte, 1)
	if _, err := io.ReadFull(conn, plen); err != nil {
		return
	}
	passwd := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(conn, passwd); err != nil {
		return
	}
	s.mu.Lock()
	s.seenUser = string(uname)
	s.seenPass = string(passwd)
	ok := string(uname) == s.wantUser && string(passwd) == s.wantPass
	if !ok {
		s.authFails++
	}
	s.mu.Unlock()
	if !ok {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return
	}
	if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
		return
	}

	// RFC 1928 CONNECT request: VER(1), CMD(1), RSV(1), ATYP(1), DST.ADDR, DST.PORT(2).
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return
	}
	atyp := req[3]
	var host string
	switch atyp {
	case 0x03: // Domain name
		dlen := make([]byte, 1)
		if _, err := io.ReadFull(conn, dlen); err != nil {
			return
		}
		domain := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(conn, domain); err != nil {
			return
		}
		host = string(domain)
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)

	s.mu.Lock()
	s.seenATYP = atyp
	s.seenHost = host
	s.seenPort = port
	s.mu.Unlock()

	upstream, err := net.DialTimeout("tcp", s.target, 2*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	// Success reply.
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, conn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, upstream)
		done <- struct{}{}
	}()
	<-done
}

func TestXEgressTransportSOCKS5AuthAndRemoteDNS(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")
	_, backendPortStr, err := net.SplitHostPort(backendAddr)
	if err != nil {
		t.Fatal(err)
	}
	backendPort, err := strconv.Atoi(backendPortStr)
	if err != nil {
		t.Fatal(err)
	}

	const wantUser = "socks-user-1"
	const wantPass = "s3cr3t-socks-pass"
	socks := startTestSOCKS5(t, wantUser, wantPass, backendAddr)
	_, socksPortStr, err := net.SplitHostPort(socks.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	socksPort, err := strconv.Atoi(socksPortStr)
	if err != nil {
		t.Fatal(err)
	}

	proxy := &config.WebProxy{
		Scheme:        "socks5",
		Host:          "127.0.0.1",
		Port:          socksPort,
		Authorization: "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass)),
	}
	rt := xEgressTransport(proxy, "x01")
	if rt == nil {
		t.Fatal("xEgressTransport returned nil")
	}
	client := &http.Client{Transport: rt, Timeout: 5 * time.Second}

	// Use an unresolvable domain name so success proves SOCKS5 remote DNS (ATYP=0x03).
	resp, err := client.Get("http://x.example.test:" + backendPortStr + "/ping")
	if err != nil {
		t.Fatalf("SOCKS5 request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "proxied-ok" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}

	socks.mu.Lock()
	gotUser, gotPass, gotATYP, gotHost, gotPort := socks.seenUser, socks.seenPass, socks.seenATYP, socks.seenHost, socks.seenPort
	socks.mu.Unlock()
	if gotUser != wantUser || gotPass != wantPass {
		t.Fatalf("SOCKS5 auth mismatch: got %q/%q", gotUser, gotPass)
	}
	if gotATYP != 0x03 || gotHost != "x.example.test" || int(gotPort) != backendPort {
		t.Fatalf("SOCKS5 target mismatch: atyp=0x%02x host=%q port=%d, want 0x03 x.example.test:%d", gotATYP, gotHost, gotPort, backendPort)
	}

	// Wrong credentials must fail without leaking credentials in the error string.
	badProxy := &config.WebProxy{
		Scheme:        "socks5",
		Host:          "127.0.0.1",
		Port:          socksPort,
		Authorization: "Basic " + base64.StdEncoding.EncodeToString([]byte("wrong-user:super-secret-leak-check")),
	}
	badClient := &http.Client{Transport: xEgressTransport(badProxy, "x01"), Timeout: 5 * time.Second}
	_, err = badClient.Get("http://x.example.test:" + backendPortStr + "/ping")
	if err == nil {
		t.Fatal("SOCKS5 auth failure unexpectedly succeeded")
	}
	if strings.Contains(err.Error(), "wrong-user") || strings.Contains(err.Error(), "super-secret-leak-check") {
		t.Fatalf("SOCKS5 error leaked credentials: %v", err)
	}
}
