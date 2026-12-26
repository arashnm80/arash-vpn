package share

import (
	"io"
	"os"
	"os/exec"
	"syscall"
)

func asUser(c *exec.Cmd) string {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	home, _ := os.UserHomeDir()
	return home
}

func dialAgent(path string) (io.ReadWriteCloser, error) {
	if path == "" || path == "SSH_AUTH_SOCK" {
		path = `\\.\pipe\openssh-ssh-agent`
	}
	return os.OpenFile(path, os.O_RDWR, 0)
}
