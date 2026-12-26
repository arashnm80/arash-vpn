package main

import (
	"time"

	"golang.org/x/sys/unix"
)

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
