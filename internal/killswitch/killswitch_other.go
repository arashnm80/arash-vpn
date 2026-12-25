//go:build !windows

package killswitch

import (
	"errors"
	"net/netip"
)

func Supported() bool         { return false }
func Active() bool            { return false }
func Enable(Options) error    { return errors.New("blocking traffic is only available on Windows") }
func Disable() error          { return nil }
func SetNames([]string) error { return nil }

func systemServers([]netip.Prefix) []netip.AddrPort { return nil }
