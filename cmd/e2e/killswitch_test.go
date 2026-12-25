package main

import (
	"net/netip"
	"testing"
)

func TestClassify(t *testing.T) {
	packet := func(src, dst string) []byte { // the shortest UDP packet there is
		p := make([]byte, 14+28)
		p[12], p[13] = 8, 0
		p[14], p[23] = 0x45, 17
		copy(p[26:], netip.MustParseAddr(src).AsSlice())
		copy(p[30:], netip.MustParseAddr(dst).AsSlice())
		return p
	}
	if got := classify(packet("192.0.2.1", leakUDP)); got != "UDP" {
		t.Errorf("a leak was not recognised: %q", got)
	}
	if got := classify(packet("172.19.88.1", leakUDP)); got != "" {
		t.Errorf("tunnelled traffic was taken for %q", got)
	}
}
