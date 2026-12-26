package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/arashnm80/arash-vpn/internal/engine"
)

// The file is there while the user wants to be connected, also after a crash
// or a restart of the computer.
func wantedPath(dir string) string { return filepath.Join(dir, "connected") }

func wasConnected(dir string) bool {
	_, err := os.Stat(wantedPath(dir))
	return err == nil
}

func (s *Server) want(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wanted = on; on {
		os.WriteFile(wantedPath(s.dir), nil, 0o600)
	} else {
		os.Remove(wantedPath(s.dir))
	}
}

// timing is a variable for the tests.
var timing = struct{ tick, asleep, answer, quit time.Duration }{5 * time.Second, 15 * time.Second, 5 * time.Second, 20 * time.Second}

// watch repairs what sleep, new networks and other programs break.
func (s *Server) watch() {
	last := time.Now().Round(0) // the clock on the wall, which goes on during sleep
	failures := 0
	for {
		select {
		case <-s.Quit:
			return
		case <-time.After(timing.tick):
		}
		now := time.Now().Round(0)
		if now.Sub(last) > timing.asleep {
			s.Engine.Logs.Add("info", "The computer was asleep; checking all connections")
			s.shares.Nudge()
			failures = 0
		}
		reason := s.broken()
		last = time.Now().Round(0)
		if reason == "" {
			failures = 0
			continue
		}
		if failures++; failures < 3 {
			continue // it may be about to recover by itself
		}
		failures = 0
		s.Engine.Logs.Add("warn", "Connecting again: "+reason)
		s.keepTrying()
	}
}

// broken says why the tunnel has to be made again, or "".
func (s *Server) broken() string {
	s.mu.Lock()
	idle := !s.wanted || s.waiting != nil && s.Engine.State().Status != engine.StatusOn
	cfg := s.cfg
	s.mu.Unlock()
	if idle {
		return ""
	}
	switch s.Engine.State().Status {
	case engine.StatusConnecting:
		return ""
	case engine.StatusOff:
		return "the tunnel is gone"
	}
	if s.Engine.ProxyMoved(cfg) {
		return "another program provides the proxy now"
	}
	if err := engine.Alive(context.Background()); err != nil {
		return "the tunnel does not answer (" + err.Error() + ")"
	}
	return ""
}

// answering makes sure that the app still answers its own window. If not, for
// example because its network handles are broken, only a new process helps.
func (s *Server) answering() {
	client := &http.Client{Timeout: timing.answer, Transport: &http.Transport{DisableKeepAlives: true}}
	failures := 0
	for {
		select {
		case <-s.Quit:
			// Closing everything takes a second or two.
			time.AfterFunc(timing.quit, s.stuck)
			return
		case <-time.After(timing.tick):
		}
		req, _ := http.NewRequest("GET", "http://"+s.host+"/api/state", nil)
		req.Header.Set("X-Token", s.token)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			failures = 0
			continue
		}
		if failures++; failures == 3 {
			fmt.Fprintln(os.Stderr, err)
			s.stuck()
		}
	}
}

// dump writes down what every part of the app is doing.
func dump(reason string) {
	buf := make([]byte, 1<<20)
	fmt.Fprintf(os.Stderr, "%s: %s\n%s\n", time.Now().UTC().Format(time.DateTime), reason, buf[:runtime.Stack(buf, true)])
}

// ExitStuck asks the supervisor for a new process.
const ExitStuck = 3

func (s *Server) stuck() {
	dump("the app is stuck")
	select {
	case <-s.Quit:
		if s.Restarting() == nil {
			os.Exit(0) // the end was wanted anyway
		}
	default:
	}
	os.Exit(ExitStuck)
}
