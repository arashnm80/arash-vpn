package main

import (
	"errors"
	"net"
	"os/exec"
	"strings"
	"time"
)

func breakTunnel() error {
	list, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, i := range list {
		addresses, _ := i.Addrs()
		for _, a := range addresses {
			if strings.HasPrefix(a.String(), "172.19.88.1") {
				return exec.Command("/sbin/ifconfig", i.Name, "down").Run()
			}
		}
	}
	return errors.New("the tunnel was not found")
}

func loseNetwork(time.Duration) (string, error) { return "", nil }
