//go:build !darwin

package platform

// SetDNS is only needed on macOS. Elsewhere the tunnel itself takes care of it.
func SetDNS(string) error { return nil }
