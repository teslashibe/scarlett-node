package main

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestXLoginForwardProxyAuthenticatesSOCKS5(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	seen := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
		greeting := make([]byte, 4)
		if _, err := io.ReadFull(rw, greeting); err != nil || string(greeting) != "\x05\x02\x00\x02" {
			return
		}
		_, _ = rw.WriteString("\x05\x02")
		_ = rw.Flush()
		head := make([]byte, 2)
		if _, err := io.ReadFull(rw, head); err != nil || head[0] != 1 {
			return
		}
		username := make([]byte, int(head[1]))
		_, _ = io.ReadFull(rw, username)
		var plen [1]byte
		_, _ = io.ReadFull(rw, plen[:])
		password := make([]byte, int(plen[0]))
		_, _ = io.ReadFull(rw, password)
		_, _ = rw.WriteString("\x01\x00")
		_ = rw.Flush()
		connect := make([]byte, 5)
		_, _ = io.ReadFull(rw, connect)
		host := make([]byte, int(connect[4])+2)
		_, _ = io.ReadFull(rw, host)
		seen <- string(username) + ":" + string(password) + "@" + string(host[:len(host)-2])
		_, _ = rw.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
		_ = rw.Flush()
		ping := make([]byte, 4)
		_, _ = io.ReadFull(rw, ping)
		_, _ = rw.Write(ping)
		_ = rw.Flush()
	}()
	raw := "socks5://synthetic:proxy-secret@127.0.0.1:" + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	local, closer, err := startXLoginForwardProxy(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(local, "http://"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	_, _ = rw.WriteString("CONNECT x.com:443 HTTP/1.1\r\nHost: x.com:443\r\n\r\n")
	_ = rw.Flush()
	status, err := rw.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("CONNECT failed: %q %v", status, err)
	}
	for {
		line, err := rw.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	_, _ = rw.WriteString("ping")
	_ = rw.Flush()
	echo := make([]byte, 4)
	if _, err := io.ReadFull(rw, echo); err != nil || string(echo) != "ping" {
		t.Fatalf("echo failed: %q %v", echo, err)
	}
	select {
	case got := <-seen:
		if got != "synthetic:proxy-secret@x.com" {
			t.Fatalf("wrong upstream request: %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("upstream proxy was not used")
	}
}

func TestXLoginForwardProxyPassesHTTPThrough(t *testing.T) {
	raw := "http://user:password@proxy.example:8080"
	local, closer, err := startXLoginForwardProxy(raw)
	if local != raw || closer != nil || err != nil {
		t.Fatalf("HTTP proxy changed: %q %v %v", local, closer, err)
	}
}
