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

func Gateway(host string) string {
	switch strings.ToLower(strings.TrimSuffix(host, ".")) {
	case "p.webshare.io":
		return Webshare
	case "gate.decodo.com":
		return Decodo
	}
	return ""
}

type Guard interface {
	Allowed(context.Context, netip.Addr) bool
}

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

func UseSecond(host string) bool {
	site, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		site = host
	}
	return sha256.Sum256([]byte(site))[0]&1 != 0
}
