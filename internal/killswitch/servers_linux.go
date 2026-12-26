package killswitch

import (
	"net/netip"
	"os"
)

// SystemServers returns the DNS servers of the real network adapters.
func SystemServers(tunnel []netip.Prefix) []netip.AddrPort {
	// systemd-resolved lists the real servers in its own file; the usual one
	// then only names resolved itself.
	for _, file := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
		data, _ := os.ReadFile(file)
		if list := nameservers(string(data), tunnel); len(list) > 0 {
			return list
		}
	}
	return nil
}
