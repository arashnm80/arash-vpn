package killswitch

import (
	"net/netip"
	"slices"
	"strings"
)

// nameservers reads both resolv.conf ("nameserver 192.0.2.1") and scutil
// ("nameserver[0] : 192.0.2.1"), without the tunnel's own server.
func nameservers(text string, tunnel []netip.Prefix) (out []netip.AddrPort) {
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasPrefix(f[0], "nameserver") {
			continue
		}
		ip, err := netip.ParseAddr(f[len(f)-1])
		server := netip.AddrPortFrom(ip, 53)
		if err != nil || slices.Contains(out, server) || slices.ContainsFunc(tunnel, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			continue
		}
		out = append(out, server)
	}
	return out
}
