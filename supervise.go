package main

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/arashnm80/arash-vpn/internal/config"
	"github.com/arashnm80/arash-vpn/internal/platform"
	"github.com/arashnm80/arash-vpn/internal/server"
)

// ownArgs are the options this program was started with, without those that it
// adds itself.
func ownArgs() []string {
	return slices.DeleteFunc(slices.Clone(os.Args[1:]), func(a string) bool {
		a = "-" + strings.TrimLeft(a, "-")
		return a == "-resume" || a == "-supervised" || strings.HasPrefix(a, "-connect=")
	})
}

// needsProcess tells whether this start leads to a running app. If not, run
// opens the window of the one that is there, or reports what is missing.
func needsProcess(dir string, resume bool) (string, bool) {
	if dir == "" {
		var err error
		if dir, err = config.Dir(); err != nil {
			return "", false
		}
	}
	if _, running := server.Running(dir); running && !resume {
		return "", false
	}
	return dir, platform.Elevated()
}

// keepRunning runs the app in a second process and starts it again whenever
// that ends in any other way than by quitting.
func keepRunning(dir string, headless bool) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	args := append(slices.Clone(os.Args[1:]), "--supervised")
	wait := time.Second
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	for {
		cmd := exec.Command(exe, args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		var crash *os.File
		if !headless { // there is no console to show the reason of a crash
			os.MkdirAll(dir, 0o700)
			if crash, err = os.OpenFile(filepath.Join(dir, "crash.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				if info, err := crash.Stat(); err == nil && info.Size() > 1<<20 {
					crash.Truncate(0)
				}
				cmd.Stderr = crash
			}
		}
		started := time.Now()
		if err = cmd.Start(); err == nil {
			ended := make(chan struct{})
			go func() {
				select {
				case s := <-stop:
					cmd.Process.Signal(s)
				case <-ended:
				}
			}()
			debug.FreeOSMemory()
			platform.TrimMemory() // from here on, this process only waits
			err = cmd.Wait()
			close(ended)
		}
		if crash != nil {
			crash.Close()
		}
		if err == nil {
			return
		}
		if time.Since(started) > time.Minute {
			wait = time.Second
		}
		time.Sleep(wait)
		wait = min(wait*2, time.Minute)
		args = append(ownArgs(), "--resume", "--supervised")
	}
}
