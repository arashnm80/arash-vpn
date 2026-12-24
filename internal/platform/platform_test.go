package platform

import (
	"net"
	"os"
	"testing"
)

// isSelf compares files, as one file can have several path spellings.
func isSelf(t *testing.T, path string) bool {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	a, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Stat(path)
	return err == nil && os.SameFile(a, b)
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
		if err != nil || !isSelf(t, got) {
			t.Errorf("%s: got %q, %v", addr, got, err)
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
		if isSelf(t, p.Path) {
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
