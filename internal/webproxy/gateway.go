// Package webproxy defines the destination policy shared by web relay and
// browser requests. Only known remote gateways may resolve a destination.
package webproxy

import (
	"context"
	"crypto/sha256"
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"
)

const (
	Webshare = "p.webshare.io."
	Decodo   = "gate.decodo.com."
)

// Gateway returns an absolute DNS name, avoiding local search domains.
// Custom proxies (including local forwarding proxies) must keep using
// the checked destination IP. Never infer trust from a suffix or username.
func Gateway(host string) string {
	switch strings.ToLower(strings.TrimSuffix(host, ".")) {
	case "p.webshare.io":
		return Webshare
	case "gate.decodo.com":
		return Decodo
	}
	return ""
}

// Guard is the node's public address and local network check.
type Guard interface {
	Allowed(context.Context, netip.Addr) bool
}

// Pick checks the whole answer set before picking the first IPv4 address,
// else the first IPv6 address. The caller pins this IP for the local socket.
func Pick(ctx context.Context, guard Guard, addrs []netip.Addr) (netip.Addr, bool) {
	var v4, v6 netip.Addr
	for _, a := range addrs {
		if !a.IsValid() || !guard.Allowed(ctx, a) {
			return netip.Addr{}, false
		}
		a = a.Unmap()
		if a.Is4() && !v4.IsValid() {
			v4 = a
		} else if a.Is6() && !v6.IsValid() {
			v6 = a
		}
	}
	if v4.IsValid() {
		return v4, true
	}
	return v6, v6.IsValid()
}

// UseSecond assigns an entire site (including its subdomains) consistently
// across rendering, verification and retries. A failed request never reroutes.
func UseSecond(host string) bool {
	site, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		site = host
	}
	return sha256.Sum256([]byte(site))[0]&1 != 0
}
