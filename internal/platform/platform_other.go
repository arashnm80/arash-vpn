//go:build !windows

package platform

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ListenerPath returns the executable that listens on a local TCP port.
func ListenerPath(port int) (string, error) {
	suffix := fmt.Sprintf(":%04X", port)
	inode := ""
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(name)
		if err != nil {
			continue
		}
		for s := bufio.NewScanner(f); s.Scan(); {
			if x := strings.Fields(s.Text()); len(x) > 9 && x[3] == "0A" && strings.HasSuffix(x[1], suffix) {
				inode = "socket:[" + x[9] + "]"
			}
		}
		f.Close()
	}
	if inode != "" {
		fds, _ := filepath.Glob("/proc/[0-9]*/fd/*")
		for _, fd := range fds {
			if link, _ := os.Readlink(fd); link == inode {
				return os.Readlink(filepath.Join(filepath.Dir(filepath.Dir(fd)), "exe"))
			}
		}
	}
	return "", errors.New("no program is listening on that port")
}

func Processes() ([]Process, error) {
	links, _ := filepath.Glob("/proc/[0-9]*/exe")
	seen := map[string]bool{}
	out := []Process{}
	for _, l := range links {
		if p, err := os.Readlink(l); err == nil && !seen[p] {
			seen[p] = true
			out = append(out, Process{filepath.Base(p), p})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func AutostartSupported() bool { return false }
func AutostartEnabled() bool   { return false }
func SetAutostart(on bool) error {
	return errors.New("starting at sign-in is only available on Windows")
}
func OpenUI(url string) error { fmt.Println("Open", url); return nil }
func SystemProxy() string     { return "" }
func Elevated() bool          { return os.Geteuid() == 0 }
func ShowInfo(text string)    { fmt.Println(text) }
func Confirm(string) bool     { return true }
func ShowError(text string)   { fmt.Fprintln(os.Stderr, text) }

func TrimMemory() {}
