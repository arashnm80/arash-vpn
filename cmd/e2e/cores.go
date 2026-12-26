package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// runCores uses the real cores of v2rayN the way it runs them for servers
// that need two: Xray offers the local port and hands over to sing-box, which
// reaches the internet.
func runCores(app, bin string) error {
	bin, err := filepath.Abs(bin)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "arash-cores-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if tmp, err = filepath.EvalSymlinks(tmp); err != nil {
		return err
	}
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	run := func(core, config string, args ...string) (func(), error) {
		file := filepath.Join(tmp, filepath.Base(core)+".json")
		if err := os.WriteFile(file, []byte(config), 0o600); err != nil {
			return nil, err
		}
		cmd := exec.Command(filepath.Join(bin, core+ext), append(args, file)...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return func() { cmd.Process.Kill(); cmd.Wait() }, cmd.Start()
	}
	stop, err := run("sing_box/sing-box", `{"log":{"level":"error"},
		"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":20001}],
		"outbounds":[{"type":"direct"}]}`, "run", "-c")
	if err != nil {
		return err
	}
	defer stop()
	stop, err = run("xray/xray", `{"log":{"loglevel":"error"},
		"inbounds":[{"tag":"socks","port":10808,"listen":"127.0.0.1","protocol":"mixed","sniffing":{"enabled":true,"destOverride":["http","tls"],"routeOnly":false},"settings":{"auth":"noauth","udp":true,"allowTransparent":false}}],
		"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":20001}]}}]}`, "run", "-c")
	if err != nil {
		return err
	}
	defer stop()
	for i := 0; ; i++ {
		a, err1 := net.Dial("tcp", "127.0.0.1:10808")
		b, err2 := net.Dial("tcp", "127.0.0.1:20001")
		if err1 == nil && err2 == nil {
			a.Close()
			b.Close()
			break
		}
		if i == 100 {
			return fmt.Errorf("the cores did not start: %v %v", err1, err2)
		}
		time.Sleep(200 * time.Millisecond)
	}

	self, err := os.Executable()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	client := filepath.Join(tmp, "AppProxied"+ext)
	if err := os.WriteFile(client, data, 0o755); err != nil {
		return err
	}
	dir := filepath.Join(tmp, "data")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{
	  "proxies": [{"id":"p","name":"v2rayN","host":"127.0.0.1","port":10808,"udp":"socks5"}],
	  "default": {"action":"proxy"}
	}`), 0o600)
	vpn := exec.Command(app, "--headless", "--connect", "--dir", dir)
	vpn.Stderr = os.Stderr
	if err := vpn.Start(); err != nil {
		return err
	}
	defer func() { vpn.Process.Kill(); vpn.Wait() }()
	state := func() (s struct{ Status, Error string }) {
		var session struct{ Host, Token string }
		data, _ := os.ReadFile(filepath.Join(dir, "session.json"))
		json.Unmarshal(data, &session)
		req, err := http.NewRequest("GET", "http://"+session.Host+"/api/state", nil)
		if err != nil {
			return
		}
		req.Header.Set("X-Token", session.Token)
		if resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}).Do(req); err == nil {
			json.NewDecoder(resp.Body).Decode(&s)
			resp.Body.Close()
		}
		return
	}
	for i := 0; state().Status != "on"; i++ {
		if i == 100 {
			return fmt.Errorf("not connected: %+v", state())
		}
		time.Sleep(200 * time.Millisecond)
	}
	failed := 0
	for _, c := range [][]string{
		{"web pages", "http", "https://example.com", "HTTP 200"},
		{"a call (UDP)", "stun", "stun.l.google.com:19302,stun.cloudflare.com:3478", "STUN OK"},
		{"web pages after the call", "http", "https://example.com", "HTTP 200"},
	} {
		out, _ := exec.Command(client, "get", c[1], c[2]).CombinedOutput()
		mark, got := "ok  ", strings.TrimSpace(string(out))
		if got != c[3] {
			mark = "FAIL"
			failed++
		}
		fmt.Printf("%s %-30s %s\n", mark, c[0], got)
	}
	if failed > 0 {
		return fmt.Errorf("%d checks failed", failed)
	}
	return nil
}
