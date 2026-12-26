//go:build !windows

package share

import (
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

// asUser runs ssh for the person who started the app with sudo, as the
// administrator has other SSH settings. It returns that person's home folder.
func asUser(c *exec.Cmd) string {
	home, _ := os.UserHomeDir()
	name := os.Getenv("SUDO_USER")
	if os.Geteuid() != 0 || name == "" || name == "root" {
		return home
	}
	u, err := user.Lookup(name)
	if err != nil {
		return home
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil {
		return home
	}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	c.Dir = "/"
	return u.HomeDir
}

func dialAgent(path string) (io.ReadWriteCloser, error) {
	if path == "" || path == "SSH_AUTH_SOCK" {
		path = os.Getenv("SSH_AUTH_SOCK")
	}
	return net.Dial("unix", path)
}
