package impersonate

import (
	"net/http"
	"testing"
)

func TestNewTransportDisablesKeepAlivesWhenProxied(t *testing.T) {
	rt := NewTransport(Options{ProxyURL: "http://user:pass@proxy.example:8080"})
	tr, ok := rt.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", rt)
	}
	if !tr.DisableKeepAlives {
		t.Fatal("DisableKeepAlives = false with ProxyURL set; want true")
	}
}

func TestNewTransportKeepsKeepAlivesWithoutProxy(t *testing.T) {
	rt := NewTransport(Options{})
	tr, ok := rt.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", rt)
	}
	if tr.DisableKeepAlives {
		t.Fatal("DisableKeepAlives = true without ProxyURL; want false")
	}
}
