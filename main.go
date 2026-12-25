// Arash VPN sends a whole Windows PC, or chosen parts of it, through a SOCKS5 proxy.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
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
	resume := flag.Bool("resume", false, "continue after an update (used by the app itself)")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if err := run(*dir, *minimized, *headless, *connect, *resume); err != nil {
		if *headless {
			fmt.Fprintln(os.Stderr, err)
		} else {
			platform.ShowError(err.Error())
		}
		os.Exit(1)
	}
}

func run(dir string, minimized, headless, connect, resume bool) error {
	if dir == "" {
		var err error
		if dir, err = config.Dir(); err != nil {
			return err
		}
	}
	if url, ok := server.Running(dir); ok && !resume {
		if minimized || headless {
			return nil
		}
		return platform.OpenUI(url)
	}
	if !platform.Elevated() {
		return fmt.Errorf("Arash VPN needs administrator rights to create the network adapter")
	}
	s, resumed, err := server.Start(dir, version, resume)
	if err != nil {
		return err
	}
	defer func() {
		s.Close()
		if r := s.Restarting(); r != nil {
			restart(s, r.Connect)
		}
	}()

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
	if !minimized && !resumed {
		platform.OpenUI(s.URL())
	}
	desktop.Run(s)
	return nil
}

// restart runs the newly installed version with the same options.
func restart(s *server.Server, connect bool) {
	args := append(os.Args[1:len(os.Args):len(os.Args)], "--resume", fmt.Sprintf("--connect=%t", connect))
	start := func() error {
		cmd := exec.Command(s.Update.Exe(), args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Start()
	}
	if start() != nil && s.Update.Rollback() == nil {
		start()
	}
}
