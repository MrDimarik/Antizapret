package main

import "net/netip"

// A fake address belongs to exactly one routing class. The same real IP
// may have two distinct fake addresses, one per class.
type Binding struct {
	Fake, Real netip.Addr
	Direct     bool
}

var special = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func isPublic(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if ip == netip.AddrFrom4([4]byte{192, 0, 0, 9}) || ip == netip.AddrFrom4([4]byte{192, 0, 0, 10}) {
		return true
	}
	for _, p := range special {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
