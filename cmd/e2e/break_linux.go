package main

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func freeze(pid int, d time.Duration) error {
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		return err
	}
	time.Sleep(d)
	return syscall.Kill(pid, syscall.SIGCONT)
}

func breakTunnel() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	r, err := unix.NewIfreq("arash-vpn")
	if err != nil {
		return err
	}
	r.SetUint16(0) // down
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, r)
}

func loseNetwork(time.Duration) (string, error) { return "", nil }
