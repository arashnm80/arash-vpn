//go:build !windows

package share

import (
	"io"
	"net"
	"os"
	"os/exec"
)

func hideWindow(*exec.Cmd) {}

func dialAgent(path string) (io.ReadWriteCloser, error) {
	if path == "" || path == "SSH_AUTH_SOCK" {
		path = os.Getenv("SSH_AUTH_SOCK")
	}
	return net.Dial("unix", path)
}
