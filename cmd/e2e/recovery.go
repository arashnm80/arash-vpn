package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// stun asks a server which address it sees.
func stun(conn *net.UDPConn, server *net.UDPAddr) (string, error) {
	q := make([]byte, 20)
	binary.BigEndian.PutUint16(q, 1)
	binary.BigEndian.PutUint32(q[4:], 0x2112a442)
	rand.Read(q[8:])
	b := make([]byte, 1500)
	var err error
	for range 4 {
		conn.WriteToUDP(q, server)
		conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		var n int
		if n, err = conn.Read(b); err != nil || n < 20 || !bytes.Equal(b[8:20], q[8:]) {
			continue
		}
		for a := b[20:n]; len(a) >= 4; {
			size := int(binary.BigEndian.Uint16(a[2:]))
			if len(a) < 4+size {
				break
			}
			if binary.BigEndian.Uint16(a) == 0x20 && size == 8 { // XOR-MAPPED-ADDRESS
				return fmt.Sprintf("%x", a[4:12]), nil
			}
			a = a[4+(size+3)/4*4:]
		}
		err = errors.New("no address in the answer")
	}
	return "", err
}

// runRecovery breaks things under a running app and measures how long it
// takes until everything works again, without anyone touching the app.
func runRecovery(app string, online bool, rounds int) error {
	tmp, err := os.MkdirTemp("", "arash-recovery-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if tmp, err = filepath.EvalSymlinks(tmp); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	program := func(name string) string { return filepath.Join(tmp, name+ext) }
	data, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	for _, name := range []string{"SocksD", "OtherSocks", "AppProxied", "AppDirect"} {
		if err := os.WriteFile(program(name), data, 0o755); err != nil {
			return err
		}
	}
	get := func(name string, args ...string) string {
		out, _ := exec.Command(program(name), append([]string{"get"}, args...)...).CombinedOutput()
		return strings.TrimSpace(string(out))
	}

	var socks *exec.Cmd
	startSocks := func(name string) error {
		socks = exec.Command(program(name), "socks", "127.0.0.1:18080")
		return socks.Start()
	}
	stopSocks := func() { socks.Process.Kill(); socks.Wait() }
	if err := startSocks("SocksD"); err != nil {
		return err
	}
	defer func() { stopSocks() }()
	sshd, cleanSSH, err := startSSH()
	if err != nil {
		return err
	}
	defer cleanSSH()

	dir := filepath.Join(tmp, "data")
	os.MkdirAll(dir, 0o700)
	settings := filepath.Join(dir, "config.json")
	if err := os.WriteFile(settings, []byte(`{
	  "proxies": [{"id":"p","name":"Test","host":"127.0.0.1","port":18080,"udp":"socks5"}],
	  "rules": [
	    {"id":"1","enabled":true,"name":"direct app","apps":["AppDirect"],"action":"direct"},
	    {"id":"2","enabled":true,"name":"direct sites","domains":["example.com","stun.l.google.com","stun.cloudflare.com"],"action":"direct"}
	  ],
	  "shares": [
	    {"id":"d","enabled":true,"server":"ssh://tester@`+sshd.address+`","port":18091,"exit":"direct"},
	    {"id":"v","enabled":true,"server":"ssh://tester@`+sshd.address+`","port":18092,"exit":"proxy","proxyId":"p"}
	  ],
	  "default": {"action":"proxy"},
	  "settings": {"bypassLan":true,"remoteDns":"tcp://198.51.100.53","logLevel":"warn","directPort":18090}
	}`), 0o600); err != nil {
		return err
	}

	var session struct {
		Host, Token string
		PID         int
	}
	call := func(method, path string) (string, error) {
		data, err := os.ReadFile(filepath.Join(dir, "session.json"))
		if err != nil {
			return "", err
		}
		if err := json.Unmarshal(data, &session); err != nil {
			return "", err
		}
		req, _ := http.NewRequest(method, "http://"+session.Host+path, nil)
		req.Header.Set("X-Token", session.Token)
		resp, err := (&http.Client{Timeout: time.Minute, Transport: &http.Transport{}}).Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("%s: %s %s", path, resp.Status, b)
		}
		return string(b), nil
	}
	status := func() string {
		var s struct{ Status string }
		out, err := call("GET", "/api/state")
		if err != nil {
			return "not running: " + err.Error()
		}
		json.Unmarshal([]byte(out), &s)
		return s.Status
	}
	kill := func() error {
		p, err := os.FindProcess(session.PID)
		if err != nil {
			return err
		}
		return p.Kill()
	}

	failed := 0
	check := func(name, detail string, ok bool) {
		mark := "ok  "
		if !ok {
			mark = "FAIL"
			failed++
		}
		fmt.Printf("%s %-52s %s\n", mark, name, detail)
	}
	// problem names the first thing that does not work.
	problem := func() string {
		if s := status(); s != "on" {
			return "status " + s
		}
		if got := get("AppProxied", "tcp", "198.51.100.10:80"); !strings.HasPrefix(got, "PROXY tcp") {
			return "proxied TCP: " + got
		}
		if got := get("AppProxied", "udp", "198.51.100.10:5000"); !strings.HasPrefix(got, "PROXY udp") {
			return "proxied UDP: " + got
		}
		if got := through(18092, "http://198.51.100.11"); !strings.Contains(got, `code "tcp"`) {
			return "VPN share: " + got
		}
		if online {
			if got := get("AppDirect", "http", "http://example.com"); got != "HTTP 200" {
				return "direct app: " + got
			}
			if got := get("AppDirect", "stun", "stun.l.google.com:19302,stun.cloudflare.com:3478"); got != "STUN OK" {
				return "direct call: " + got
			}
			for _, port := range []int{18090, 18091} {
				if got := through(port, "http://example.com"); !strings.HasPrefix(got, "HTTP 200") {
					return fmt.Sprintf("port %d: %s", port, got)
				}
			}
		} else if got := through(18091, "http://"+sshd.address); !strings.Contains(got, "host unreachable") {
			return "direct share: " + got
		}
		return ""
	}
	recovers := func(name string, limit time.Duration) {
		start := time.Now()
		last := ""
		for {
			if last = problem(); last == "" {
				check(name, "everything works after "+time.Since(start).Round(100*time.Millisecond).String(), true)
				return
			}
			if time.Since(start) > limit {
				check(name, last, false)
				return
			}
			time.Sleep(300 * time.Millisecond)
		}
	}

	var ended chan error
	start := func() error {
		cmd := exec.Command(app, "--headless", "--supervise", "--dir", dir)
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			return err
		}
		ended = make(chan error, 1)
		go func() { ended <- cmd.Wait() }()
		for range 75 {
			if !strings.HasPrefix(status(), "not running") {
				return nil
			}
			time.Sleep(200 * time.Millisecond)
		}
		return errors.New("the app did not start")
	}
	quit := func() {
		call("POST", "/api/quit")
		select {
		case err := <-ended:
			check("quitting ends both processes", "", err == nil)
		case <-time.After(20 * time.Second):
			check("quitting ends both processes", "still running", false)
		}
	}
	if err := start(); err != nil {
		return err
	}
	defer call("POST", "/api/quit")
	if _, err := call("POST", "/api/connect"); err != nil {
		return err
	}
	recovers("first connection", 20*time.Second)

	before := session
	kill()
	recovers("the app is killed", 30*time.Second)
	check("the open window still belongs to it", "", session.PID != before.PID && session.Host == before.Host && session.Token == before.Token)

	if err := freeze(session.PID, 25*time.Second); err != nil {
		return err
	}
	recovers("25 s asleep", 30*time.Second)

	for range rounds {
		pid := session.PID
		if err := breakTunnel(); err != nil {
			return err
		}
		recovers("the network adapter of the tunnel fails", 90*time.Second)
		if session.PID != pid {
			fmt.Println("     with a new process")
		}
	}

	if online && runtime.GOOS == "windows" {
		out, err := loseNetwork(15 * time.Second)
		if err != nil {
			return fmt.Errorf("%w %s", err, out)
		}
		recovers("15 s without a network", 60*time.Second)
	}

	stopSocks()
	kill()
	time.Sleep(4 * time.Second)
	if err := startSocks("SocksD"); err != nil {
		return err
	}
	recovers("a restart in which the proxy program comes later", 40*time.Second)

	stopSocks()
	if err := startSocks("OtherSocks"); err != nil {
		return err
	}
	time.Sleep(25 * time.Second)
	recovers("another program provides the proxy", 20*time.Second)
	logs, _ := call("GET", "/api/logs?since=0")
	check("and is kept out of the tunnel", "", strings.Contains(logs, "another program provides"))

	call("POST", "/api/disconnect")
	kill()
	time.Sleep(12 * time.Second)
	check("disconnected stays disconnected after a crash", status(), status() == "off")

	call("POST", "/api/connect")
	quit()
	os.Truncate(settings, 100) // as after a power cut
	if err := start(); err != nil {
		return err
	}
	time.Sleep(3 * time.Second)
	check("quitting is remembered", status(), status() == "off")
	call("POST", "/api/connect")
	recovers("the settings file is damaged", 20*time.Second)
	logs, _ = call("GET", "/api/logs?since=0")
	quit()
	if failed > 0 {
		fmt.Println(logs)
		return fmt.Errorf("%d checks failed", failed)
	}
	return nil
}
