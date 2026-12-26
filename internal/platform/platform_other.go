//go:build !windows

package platform

import (
	"errors"
	"fmt"
	"os"
)

func AutostartSupported() bool { return false }
func AutostartEnabled() bool   { return false }
func SetAutostart(on bool) error {
	return errors.New("starting at sign-in is only available on Windows")
}

// OpenUI only prints the address, which contains a key: as an argument of a
// browser, every user of the computer could read it.
func OpenUI(url string) error {
	fmt.Println("Open this address in a browser. Keep it private, as it controls Arash VPN:")
	fmt.Println(url)
	return nil
}

func SystemProxy() string   { return "" }
func Elevated() bool        { return os.Geteuid() == 0 }
func ShowInfo(text string)  { fmt.Println(text) }
func Confirm(string) bool   { return true }
func ShowError(text string) { fmt.Fprintln(os.Stderr, text) }

func TrimMemory() {}
