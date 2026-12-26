package killswitch

import (
	"net/netip"
	"os/exec"
	"strings"
)

// SystemServers returns the DNS servers of the real network adapters.
func SystemServers(tunnel []netip.Prefix) []netip.AddrPort {
	out, _ := exec.Command("/usr/sbin/scutil", "--dns").Output()
	// The second part lists what belongs to each adapter.
	all, scoped, _ := strings.Cut(string(out), "(for scoped queries)")
	if list := nameservers(scoped, tunnel); len(list) > 0 {
		return list
	}
	return nameservers(all, tunnel)
}
