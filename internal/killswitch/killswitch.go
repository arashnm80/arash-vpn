// Package killswitch keeps traffic from leaving the computer outside the
// tunnel. On Windows it uses filters that the system itself enforces and
// keeps, so they work while this program is closed, updating or broken.
package killswitch

import (
	_ "embed"
	"net/netip"
)

// Options says what may still pass while everything else is blocked.
type Options struct {
	Apps   []string       // executables, by full path
	Tunnel []netip.Prefix // addresses of the tunnel adapter
	LAN    bool           // local network, except DNS
	// Names are the hosts needed to reach the proxy server: "example.com" for
	// one name, ".example.com" for everything below it. Windows looks names
	// up in one shared service, so these cannot be allowed per program.
	// Instead, Windows sends exactly these lookups to a Resolver.
	Names []string
}

// RecoveryScript removes the filters without this program.
//
//go:embed unblock.ps1
var RecoveryScript []byte
