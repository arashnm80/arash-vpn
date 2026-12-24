// Arash VPN sends a whole Windows PC, or chosen parts of it, through a SOCKS5 proxy.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/arashnm80/arash-vpn/internal/config"
	"github.com/arashnm80/arash-vpn/internal/desktop"
	"github.com/arashnm80/arash-vpn/internal/platform"
	"github.com/arashnm80/arash-vpn/internal/server"
)

var version = "dev"

func main() {
	minimized := flag.Bool("minimized", false, "start in the tray without opening the window")
	headless := flag.Bool("headless", false, "run without a tray icon or window")
	connect := flag.Bool("connect", false, "connect at start")
	dir := flag.String("dir", "", "folder for settings (default: the user's application data)")
	showVersion := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if err := run(*dir, *minimized, *headless, *connect); err != nil {
		if *headless {
			fmt.Fprintln(os.Stderr, err)
		} else {
			platform.ShowError(err.Error())
		}
		os.Exit(1)
	}
}

func run(dir string, minimized, headless, connect bool) error {
	if dir == "" {
		var err error
		if dir, err = config.Dir(); err != nil {
			return err
		}
	}
	if url, ok := server.Running(dir); ok {
		if minimized || headless {
			return nil
		}
		return platform.OpenUI(url)
	}
	if !platform.Elevated() {
		return fmt.Errorf("Arash VPN needs administrator rights to create the network adapter")
	}
	s, err := server.Start(dir)
	if err != nil {
		return err
	}
	defer s.Close()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signals
		s.RequestQuit()
	}()
	if connect || s.AutoConnect() {
		s.ConnectWhenReady()
	}
	if headless {
		fmt.Println(s.URL())
		<-s.Quit
		return nil
	}
	if !minimized {
		platform.OpenUI(s.URL())
	}
	desktop.Run(s)
	return nil
}
