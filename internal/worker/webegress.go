package worker

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/teslashibe/scarlett-node/internal/webproxy"
)

var deniedWebIPv4 = prefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)

var (
	allowedWebIPv6 = netip.MustParsePrefix("2000::/3")
	deniedWebIPv6  = prefixes("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")
)

func prefixes(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(values))
	for i, value := range values {
		out[i] = netip.MustParsePrefix(value)
	}
	return out
}

func inAny(addr netip.Addr, ranges []netip.Prefix) bool {
	for _, prefix := range ranges {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

const (
	webNAT64Refresh = 10 * time.Minute
	webLocalRefresh = time.Minute
)

type WebEgress struct {
	mu       sync.Mutex
	nat64    []netip.Prefix
	nat64At  time.Time
	local    []netip.Prefix
	localAt  time.Time
	now      func() time.Time
	discover func(context.Context) ([]netip.Addr, error)
	addrs    func() ([]net.Addr, error)
}

func NewWebEgress() *WebEgress {
	return &WebEgress{
		now: time.Now,
		discover: func(ctx context.Context) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip6", "ipv4only.arpa")
		},
		addrs: net.InterfaceAddrs,
	}
}

func NewWebEgressWith(nat64 []netip.Prefix, local []netip.Prefix) *WebEgress {
	answers := []netip.Addr{}
	for _, prefix := range nat64 {
		if prefix.Bits() == 96 && prefix.Addr().Is6() {
			b := prefix.Masked().Addr().As16()
			b[12], b[13], b[14], b[15] = 192, 0, 0, 170
			answers = append(answers, netip.AddrFrom16(b))
		}
	}
	interfaces := []net.Addr{}
	for _, prefix := range local {
		ip := net.IP(prefix.Addr().AsSlice())
		interfaces = append(interfaces, &net.IPNet{IP: ip, Mask: net.CIDRMask(prefix.Bits(), len(ip)*8)})
	}
	return &WebEgress{
		now:      time.Now,
		discover: func(context.Context) ([]netip.Addr, error) { return answers, nil },
		addrs:    func() ([]net.Addr, error) { return interfaces, nil },
	}
}

var defaultWebEgress = NewWebEgress()

func DefaultWebEgress() *WebEgress { return defaultWebEgress }

func KeepWebEgressFresh(ctx context.Context) {
	defaultWebEgress.Keep(ctx)
}

func (g *WebEgress) Keep(ctx context.Context) {
	tick := time.NewTicker(webLocalRefresh)
	defer tick.Stop()
	for {
		g.refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (g *WebEgress) refresh(ctx context.Context) {
	g.mu.Lock()
	now := g.now()
	wantNAT64 := g.nat64At.IsZero() || now.Sub(g.nat64At) >= webNAT64Refresh
	wantLocal := g.localAt.IsZero() || now.Sub(g.localAt) >= webLocalRefresh
	discover, addrs := g.discover, g.addrs
	g.mu.Unlock()
	var nat64 []netip.Prefix
	if wantNAT64 && discover != nil {
		lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		found, err := discover(lookupCtx)
		cancel()
		if err == nil {
			nat64 = nat64Prefixes(found)
		}
	}
	var local []netip.Prefix
	if wantLocal && addrs != nil {
		if list, err := addrs(); err == nil {
			for _, a := range list {
				if prefix, ok := localNetwork(a); ok {
					local = append(local, prefix)
				}
			}
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if wantNAT64 {
		g.nat64, g.nat64At = nat64, now
	}
	if wantLocal {
		g.local, g.localAt = local, now
	}
}

const (
	localIPv6SiteBits = 56
	localIPv4MinBits  = 16
	localIPv6MinBits  = 32
)

func localNetwork(a net.Addr) (netip.Prefix, bool) {
	var ip net.IP
	bits := -1
	switch v := a.(type) {
	case *net.IPNet:
		ip = v.IP
		if ones, size := v.Mask.Size(); size != 0 {
			bits = ones
		}
	case *net.IPAddr:
		ip = v.IP
	default:
		prefix, err := netip.ParsePrefix(a.String())
		if err != nil {
			addr, err := netip.ParseAddr(a.String())
			if err != nil {
				return netip.Prefix{}, false
			}
			return netip.PrefixFrom(addr.Unmap().WithZone(""), addr.Unmap().BitLen()), true
		}
		ip, bits = net.IP(prefix.Addr().AsSlice()), prefix.Bits()
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() && bits > 32 {
		bits -= 96
	}
	if bits < 0 || bits > addr.BitLen() {
		bits = addr.BitLen()
	}
	if addr.Is4() {
		bits = max(bits, localIPv4MinBits)
	} else {
		if allowedWebIPv6.Contains(addr) {
			bits = min(bits, localIPv6SiteBits)
		}
		bits = max(bits, localIPv6MinBits)
	}
	return netip.PrefixFrom(addr, bits).Masked(), true
}

func (g *WebEgress) isLocal(addr netip.Addr) bool {
	for _, prefix := range g.local {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func nat64Prefixes(answers []netip.Addr) []netip.Prefix {
	out := []netip.Prefix{}
	for _, a := range answers {
		if !a.Is6() || a.Is4In6() {
			continue
		}
		b := a.As16()
		if b[12] != 192 || b[13] != 0 || b[14] != 0 || b[15] != 170 && b[15] != 171 {
			continue
		}
		prefix, err := a.WithZone("").Prefix(96)
		if err == nil && !inAny(prefix.Addr(), out) {
			out = append(out, prefix)
		}
	}
	return out
}

func (g *WebEgress) Allowed(ctx context.Context, addr netip.Addr) bool {
	g.refresh(ctx)
	g.mu.Lock()
	defer g.mu.Unlock()
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if g.isLocal(addr) {
		return false
	}
	if addr.Is6() {
		for _, prefix := range g.nat64 {
			if prefix.Contains(addr) {
				b := addr.As16()
				embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
				return !inAny(embedded, deniedWebIPv4) && !g.isLocal(embedded)
			}
		}
		return allowedWebIPv6.Contains(addr) && !inAny(addr, deniedWebIPv6)
	}
	return addr.Is4() && !inAny(addr, deniedWebIPv4)
}

func (g *WebEgress) pickWebAddr(ctx context.Context, addrs []netip.Addr) (netip.Addr, bool) {
	return webproxy.Pick(ctx, g, addrs)
}
