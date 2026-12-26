package platform

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ListenerPath returns the executable that listens on a local TCP port.
func ListenerPath(port int) (string, error) {
	out, _ := exec.Command("/usr/sbin/lsof", "-nP", "-t", fmt.Sprintf("-iTCP:%d", port), "-sTCP:LISTEN").Output()
	for _, pid := range strings.Fields(string(out)) {
		if n, err := strconv.Atoi(pid); err == nil {
			if path, err := processPath(n); err == nil {
				return path, nil
			}
		}
	}
	return "", errors.New("no program is listening on that port")
}

// processPath uses the call behind proc_pidpath, which reports paths in the
// same way as the engine sees them.
func processPath(pid int) (string, error) {
	const pidInfo, pathInfo = 2, 11
	buf := make([]byte, 4096)
	_, _, errno := syscall.Syscall6(syscall.SYS_PROC_INFO, pidInfo, uintptr(pid), pathInfo, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return "", errno
	}
	path, _, _ := bytes.Cut(buf, []byte{0})
	return string(path), nil
}

func Processes() ([]Process, error) {
	list, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := []Process{}
	for _, p := range list {
		if path, err := processPath(int(p.Proc.P_pid)); err == nil && path != "" && !seen[path] {
			seen[path] = true
			out = append(out, Process{filepath.Base(path), path})
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

const dnsKey = "State:/Network/Service/arash-vpn/DNS"

// SetDNS makes macOS send every lookup to server; empty undoes that. macOS
// would otherwise ask the router, which is outside the tunnel. The setting is
// not permanent: it is gone after a restart of the computer.
func SetDNS(server string) error {
	script := "remove " + dnsKey + "\n"
	if server != "" {
		script = "d.init\nd.add ServerAddresses * " + server + "\nd.add SupplementalMatchDomains * \"\"\nd.add SupplementalMatchDomainsNoSearch # 1\nset " + dnsKey + "\n"
	}
	cmd := exec.Command("/usr/sbin/scutil")
	cmd.Stdin = strings.NewReader(script + "quit\n")
	out, err := cmd.CombinedOutput()
	if server != "" && err == nil && len(bytes.TrimSpace(out)) > 0 {
		err = errors.New(strings.TrimSpace(string(out)))
	}
	// Answers from before are no longer right.
	exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
	return err
}
