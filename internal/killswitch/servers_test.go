package killswitch

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestNameservers(t *testing.T) {
	tunnel := []netip.Prefix{netip.MustParsePrefix("172.19.88.0/30")}
	for text, want := range map[string]string{
		"# comment\nnameserver 172.19.88.2\nnameserver 192.168.1.1\nsearch lan\n":                                                    "[192.168.1.1:53]",
		"resolver #1\n  nameserver[0] : 192.168.1.1\n  nameserver[1] : 9.9.9.9\n  if_index : 6 (en0)\n  nameserver[0] : 192.168.1.1": "[192.168.1.1:53 9.9.9.9:53]",
		"nameserver\nnameserver nonsense": "[]",
	} {
		if got := fmt.Sprint(nameservers(text, tunnel)); got != want {
			t.Errorf("%q: %s", text, got)
		}
	}
}
