package access

import (
	"net/netip"
	"strings"
)

// ipv6PrefixBits is the prefix length authorized for an IPv6 client. An
// individual /128 address is not stable — privacy extensions (RFC 8981) rotate
// the host bits on both home and mobile networks, and on cellular the whole
// /64 is a single device's allocation. Authorizing the /64 is the stable unit
// that identifies "this LAN" (or "this device's cellular network"), mirroring
// how a single public IPv4 covers an entire NAT'd household.
const ipv6PrefixBits = 64

// NormalizeIP returns the form in which a client address is stored and allowed:
// an IPv4 host or an IPv6 /64. It returns "" if raw is not an address.
func NormalizeIP(raw string) string {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.WithZone("").Prefix(ipv6PrefixBits)
	if err != nil {
		return ""
	}
	return prefix.String()
}

// Storing the canonical form keeps the UNIQUE(api_key_id, cidr) constraint
// meaningful and lets remove match add.
//
// net/netip is used rather than net.ParseIP/ParseCIDR because the latter pair
// mis-handles IPv4-mapped IPv6 input: net.ParseIP("::ffff:8.8.8.8").To4() is
// non-nil, so a "/32" suffix would then be applied to a 128-bit address and
// yield "::/32" — a vastly wider grant than the single host requested. Worse,
// "::ffff:0:0/96" renders as "0.0.0.0/0", slipping past the default-route
// check below. Unmapping first, and rejecting 4-in-6 prefixes outright,
// removes that ambiguity: an IPv4 grant must be written as IPv4.
func canonicalizeCIDR(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}

	if addr, err := netip.ParseAddr(s); err == nil {
		addr = addr.Unmap()
		if addr.Zone() != "" {
			return "", false // link-local zones are not routable grants
		}
		return netip.PrefixFrom(addr, addr.BitLen()).String(), true
	}

	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "", false
	}
	if p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return "", false
	}
	// Reject the default route (0.0.0.0/0 or ::/0): assigning it would turn a
	// key's client into allow-all and silently defeat the allowlist for that
	// host.
	if p.Bits() == 0 {
		return "", false
	}
	return p.Masked().String(), true
}
