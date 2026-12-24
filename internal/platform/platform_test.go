package platform

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func self(t *testing.T) string {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	return exe
}

func TestListenerPath(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Logf("skipping %s: %v", addr, err)
			continue
		}
		defer l.Close()
		got, err := ListenerPath(l.Addr().(*net.TCPAddr).Port)
		if err != nil || !strings.EqualFold(got, self(t)) {
			t.Errorf("%s: got %q, %v; want %q", addr, got, err, self(t))
		}
	}
	if got, err := ListenerPath(1); err == nil {
		t.Errorf("port 1 is owned by %q", got)
	}
}

func TestProcessesIncludesSelf(t *testing.T) {
	list, err := Processes()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if strings.EqualFold(p.Path, self(t)) {
			return
		}
	}
	t.Errorf("own process missing from %d programs", len(list))
}

func TestAutostart(t *testing.T) {
	if !AutostartSupported() || os.Getenv("CI") == "" {
		t.Skip("changes the computer's scheduled tasks; only runs in CI on Windows")
	}
	if err := SetAutostart(true); err != nil {
		t.Fatal(err)
	}
	if !AutostartEnabled() {
		t.Error("the task was not created")
	}
	if err := SetAutostart(false); err != nil {
		t.Fatal(err)
	}
	if AutostartEnabled() {
		t.Error("the task was not removed")
	}
}
