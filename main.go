// Arash VPN sends a whole computer, or chosen parts of it, through a SOCKS5 proxy.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/arashnm80/arash-vpn/internal/config"
	"github.com/arashnm80/arash-vpn/internal/desktop"
	"github.com/arashnm80/arash-vpn/internal/killswitch"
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
	unblock := flag.Bool("unblock", false, "let traffic through again that the app is blocking, and turn that setting off")
	supervise := flag.Bool("supervise", false, "with --headless: start again after a crash, as the app does otherwise")
	supervised := flag.Bool("supervised", false, "used by the app itself")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if *unblock {
		if err := allowTraffic(*dir); err != nil {
			report(*headless, err.Error())
			os.Exit(1)
		}
		text := "Traffic is no longer blocked."
		if *headless {
			fmt.Println(text)
		} else {
			platform.ShowInfo(text)
		}
		return
	}
	if (*supervise || !*headless) && !*supervised {
		if folder, ok := needsProcess(*dir, *resume); ok {
			keepRunning(folder, *headless)
			return
		}
	}
	if err := run(*dir, *minimized, *headless, *connect, *resume); err != nil {
		if *supervised && *resume {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1) // tried again in a moment
		}
		text := err.Error()
		if killswitch.Active() {
			text += "\n\nTraffic outside the tunnel is still blocked. To use the internet without Arash VPN, run it with --unblock."
		}
		report(*headless, text)
		if *supervised {
			return // the user has seen it, and trying again would not help
		}
		os.Exit(1)
	}
}

// endings are the signals that ask the app to quit. Closing the terminal is
// one of them, unless the app was started to outlive it.
func endings() []os.Signal {
	list := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		list = append(list, syscall.SIGHUP)
	}
	return list
}

func report(headless bool, text string) {
	if headless {
		fmt.Fprintln(os.Stderr, text)
	} else {
		platform.ShowError(text)
	}
}

func allowTraffic(dir string) error {
	if !platform.Elevated() {
		return errors.New("run this as administrator")
	}
	if dir == "" {
		dir, _ = config.Dir()
	}
	return server.Unblock(dir)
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
		return desktop.Show(url)
	}
	if !platform.Elevated() {
		if runtime.GOOS != "windows" {
			return errors.New("Arash VPN needs administrator rights to create the network adapter: run it with sudo")
		}
		return errors.New("Arash VPN needs administrator rights to create the network adapter")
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
	signal.Notify(signals, endings()...)
	// Left behind if the app was ended by force; then nothing would be found.
	platform.SetDNS("")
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
	if !resumed {
		desktop.CloseOld() // windows of an instance that was ended by force
	}
	desktop.Run(s, !minimized && !resumed)
	return nil
}

// restart runs the newly installed version with the same options.
func restart(s *server.Server, connect bool) {
	args := append(ownArgs(), "--resume", fmt.Sprintf("--connect=%t", connect))
	start := func() error {
		cmd := exec.Command(s.Update.Exe(), args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Start()
	}
	if start() != nil && s.Update.Rollback() == nil {
		start()
	}
}
