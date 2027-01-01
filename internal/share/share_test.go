package share

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/arashnm80/arash-vpn/internal/config"

	"golang.org/x/crypto/ssh"
)

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func newKey(t *testing.T, path string) ssh.PublicKey {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	key, _ := ssh.NewPublicKey(pub)
	return key
}

// link stands for the network between here and the server. When frozen, the
// connections of that moment stay open but carry nothing, as after a roaming
// laptop lost its address.
type link struct {
	mu    sync.Mutex
	gates []*atomic.Bool
	count int
}

func (l *link) freeze() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, g := range l.gates {
		g.Store(true)
	}
}

func (l *link) connections() int { l.mu.Lock(); defer l.mu.Unlock(); return l.count }

func (l *link) run(t *testing.T, to string) int {
	in, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close() })
	go func() {
		for {
			a, err := in.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", to)
			if err != nil {
				a.Close()
				continue
			}
			frozen := new(atomic.Bool)
			l.mu.Lock()
			l.gates = append(l.gates, frozen)
			l.count++
			l.mu.Unlock()
			pass := func(to, from net.Conn) {
				buf := make([]byte, 32<<10)
				for {
					n, err := from.Read(buf)
					if frozen.Load() {
						return // the other side never hears about it
					}
					if err != nil {
						to.Close()
						return
					}
					to.Write(buf[:n])
				}
			}
			go pass(a, b)
			go pass(b, a)
			t.Cleanup(func() { a.Close(); b.Close() })
		}
	}()
	return in.Addr().(*net.TCPAddr).Port
}

type setup struct {
	link *link
	dir  string
	cfg  *config.Config
	port int // on the server
}

// start runs a real OpenSSH server, a web site and a VPN proxy.
func start(t *testing.T, sshdOptions string) *setup {
	if runtime.GOOS != "linux" {
		t.Skip("needs an OpenSSH server for Linux")
	}
	const sshd = "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		if os.Getenv("NEED_SSHD") != "" {
			t.Fatal(err)
		}
		t.Skip("no OpenSSH server is installed")
	}
	dir := t.TempDir()
	os.Mkdir("/run/sshd", 0o755) // needed as root
	path := func(name string) string { return filepath.Join(dir, name) }
	host, client := newKey(t, path("host")), newKey(t, path("client"))
	os.WriteFile(path("authorized"), ssh.MarshalAuthorizedKey(client), 0o600)
	port := freePort(t)
	os.WriteFile(path("sshd_config"), fmt.Appendf(nil, "Port %d\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\nPidFile none\nUsePAM no\nStrictModes no\nPermitRootLogin yes\n%s\n",
		port, path("host"), path("authorized"), sshdOptions), 0o600)
	cmd := exec.Command(sshd, "-D", "-e", "-f", path("sshd_config"))
	log, _ := os.Create(path("sshd.log"))
	cmd.Stderr = log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			data, _ := os.ReadFile(path("sshd.log"))
			t.Logf("sshd: %s", data)
		}
	})
	wait(t, "sshd", func() bool {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			c.Close()
		}
		return err == nil
	})

	s := &setup{link: new(link), dir: dir, port: freePort(t)}
	outside := s.link.run(t, fmt.Sprintf("127.0.0.1:%d", port))
	os.WriteFile(path("known_hosts"), fmt.Appendf(nil, "[127.0.0.1]:%d %s", outside, ssh.MarshalAuthorizedKey(host)), 0o600)
	me, _ := user.Current()
	os.WriteFile(path("ssh_config"), fmt.Appendf(nil, "Host my-server\n HostName 127.0.0.1\n Port %d\n User %s\n IdentityFile %s\n UserKnownHostsFile %s\n",
		outside, me.Username, path("client"), path("known_hosts")), 0o600)

	oldTiming, oldAllowed := timing, allowed
	sshOptions = []string{"-F", path("ssh_config")}
	timing.check, timing.answer, timing.firstRetry = 300*time.Millisecond, 700*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { timing, allowed, sshOptions = oldTiming, oldAllowed, nil })
	allowed = func(netip.Addr, bool) bool { return true } // everything is on this computer here

	s.cfg = config.Default()
	s.cfg.Shares = []config.Share{{ID: "a", Name: "a", Enabled: true, Server: "my-server", Port: s.port, Exit: config.ActionDirect}}
	return s
}

func (s *setup) manager(t *testing.T) *Manager {
	m := NewManager(s.dir, nil, func(level, text string) { t.Log(level, text) })
	t.Cleanup(m.Close)
	if err := s.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := m.Set(s.cfg); err != nil {
		t.Fatal(err)
	}
	return m
}

func wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(30 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("never happened: " + what)
}

func waitFor(t *testing.T, m *Manager, status string) {
	t.Helper()
	wait(t, "status "+status, func() bool { return m.States()["a"].Status == status })
}

func site(t *testing.T) string {
	w := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "the site") }))
	t.Cleanup(w.Close)
	return w.URL
}

func fetch(proxyURL, site string) (string, error) {
	u, _ := url.Parse(proxyURL)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return u, nil }, DisableKeepAlives: true}}
	resp, err := c.Get(site)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return string(data), err
}

func (s *setup) works(t *testing.T, site string) {
	t.Helper()
	for _, scheme := range []string{"socks5", "http"} {
		if got, err := fetch(fmt.Sprintf("%s://127.0.0.1:%d", scheme, s.port), site); got != "the site" {
			t.Error(scheme, got, err)
		}
	}
}

func listening(port int) bool {
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err == nil {
		c.Close()
	}
	return err == nil
}

func TestShareDirect(t *testing.T) {
	s, web := start(t, ""), site(t)
	m := s.manager(t)
	waitFor(t, m, StatusOn)
	s.works(t, web)

	// The same settings again must not start a second copy.
	before := m.tasks["a"]
	if err := m.Set(s.cfg); err != nil || m.tasks["a"] != before || s.link.connections() != 1 {
		t.Error("started again", err, s.link.connections())
	}
	time.Sleep(4 * timing.check)
	if s.link.connections() != 1 {
		t.Error("a healthy share was restarted")
	}
	m.Close()
	wait(t, "the port is free on the server", func() bool { return !listening(s.port) })
}

func TestFrozenLinkIsReplaced(t *testing.T) {
	s, web := start(t, ""), site(t)
	m := s.manager(t)
	waitFor(t, m, StatusOn)
	s.link.freeze() // the server keeps the old listener
	wait(t, "a new connection", func() bool { return s.link.connections() >= 2 && m.States()["a"].Status == StatusOn })
	s.works(t, web)
}

func TestLeftoverOfACrash(t *testing.T) {
	s, web := start(t, ""), site(t)
	first := s.manager(t)
	waitFor(t, first, StatusOn)
	s.link.freeze()
	first.Close() // the server does not hear of it, as after a crash
	if !listening(s.port) {
		t.Fatal("there is no leftover to test with")
	}
	waitFor(t, s.manager(t), StatusOn)
	s.works(t, web)
}

func TestShareVPN(t *testing.T) {
	s, web := start(t, ""), site(t)
	vpnPort := freePort(t)
	var used atomic.Int32
	vpn := newProxy((&direct{}).dialAny)
	t.Cleanup(vpn.Close)
	run := func() net.Listener {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", vpnPort))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				used.Add(1)
				go vpn.handle(c)
			}
		}()
		return l
	}
	l := run()
	s.cfg.Proxies = []config.Proxy{{ID: "p", Host: "127.0.0.1", Port: vpnPort, UDP: "block"}}
	s.cfg.Shares[0].Exit = config.ActionProxy
	m := s.manager(t)
	waitFor(t, m, StatusOn)
	n := used.Load()
	s.works(t, web)
	if used.Load() < n+2 {
		t.Error("traffic did not use the VPN's proxy")
	}
	l.Close()
	waitFor(t, m, StatusWaiting)
	if got, err := fetch(fmt.Sprintf("socks5://127.0.0.1:%d", s.port), web); err == nil {
		t.Error("traffic found another way out:", got)
	}
	run()
	waitFor(t, m, StatusOn)
	s.works(t, web)
	if s.link.connections() != 1 {
		t.Error("the connection was restarted although only the VPN was down")
	}
}

func TestBothExitsStaySeparate(t *testing.T) {
	s := start(t, "")
	vpn := newProxy((&direct{}).dialAny)
	t.Cleanup(vpn.Close)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { l.Close() })
	var viaVPN atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			viaVPN.Add(1)
			go vpn.handle(c)
		}
	}()
	other := freePort(t)
	s.cfg.Proxies = []config.Proxy{{ID: "p", Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, UDP: "block"}}
	s.cfg.Shares = append(s.cfg.Shares, config.Share{ID: "b", Enabled: true, Server: "my-server", Port: other, Exit: config.ActionProxy})
	timing.check = time.Hour // its tests would count too
	m := s.manager(t)
	wait(t, "both", func() bool { st := m.States(); return st["a"].Status == StatusOn && st["b"].Status == StatusOn })
	web := site(t)
	s.works(t, web)
	if viaVPN.Load() != 0 {
		t.Error("the direct share used the VPN")
	}
	if got, err := fetch(fmt.Sprintf("socks5://127.0.0.1:%d", other), web); got != "the site" || viaVPN.Load() != 1 {
		t.Error("the VPN share did not use the VPN", got, err, viaVPN.Load())
	}
}

func TestPublicListenerIsRefused(t *testing.T) {
	s := start(t, "GatewayPorts yes")
	m := s.manager(t)
	waitFor(t, m, StatusFailed)
	if e := m.States()["a"].Error; !strings.Contains(e, "GatewayPorts") {
		t.Error(e)
	}
}

func TestOtherProgramsAreLeftAlone(t *testing.T) {
	s := start(t, "")
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", s.port))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	m := s.manager(t)
	waitFor(t, m, StatusFailed)
	if e := m.States()["a"].Error; !strings.Contains(e, "in use") {
		t.Error(e)
	}
	if !listening(s.port) {
		t.Error("the other program was stopped")
	}
}

func TestUnknownServerIsRefused(t *testing.T) {
	s := start(t, "")
	os.WriteFile(filepath.Join(s.dir, "known_hosts"), nil, 0o600)
	m := s.manager(t)
	waitFor(t, m, StatusFailed)
	if e := m.States()["a"].Error; !strings.Contains(e, "not known yet") {
		t.Error(e)
	}
}

func TestLocalProxy(t *testing.T) {
	old := allowed
	defer func() { allowed = old }()
	allowed = func(netip.Addr, bool) bool { return true }
	c := config.Default()
	c.Settings.DirectPort = freePort(t)
	m := NewManager(t.TempDir(), nil, func(level, text string) { t.Log(level, text) })
	defer m.Close()
	if err := m.Set(c); err != nil {
		t.Fatal(err)
	}
	wait(t, "the local proxy", func() bool { return m.States()[LocalID].Status == StatusOn })
	if runtime.GOOS == "windows" {
		return // the real adapter does not reach this test's web site; the end-to-end test covers it
	}
	web := site(t)
	for _, scheme := range []string{"socks5", "http"} {
		if got, err := fetch(fmt.Sprintf("%s://127.0.0.1:%d", scheme, c.Settings.DirectPort), web); got != "the site" {
			t.Error(scheme, got, err)
		}
	}
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", c.Settings.DirectPort))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\n\r\nGET / HTTP/1.0\r\n\r\n", strings.TrimPrefix(web, "http://"))
	r := bufio.NewReader(conn)
	if line, _ := r.ReadString('\n'); !strings.Contains(line, "200") {
		t.Error("CONNECT:", line)
	}
	if rest, _ := io.ReadAll(r); !strings.HasSuffix(string(rest), "the site") {
		t.Errorf("CONNECT: %q", rest)
	}
}

func TestAllowed(t *testing.T) {
	for ip, want := range map[string][2]bool{ // for this computer, for the servers
		"1.1.1.1": {true, true}, "192.168.1.1": {true, false}, "10.0.0.1": {true, false}, "100.64.0.1": {true, false},
		"127.0.0.1": {false, false}, "0.0.0.0": {false, false}, "169.254.1.1": {false, false}, "255.255.255.255": {false, false},
	} {
		a := netip.MustParseAddr(ip)
		if got := [2]bool{allowed(a, false), allowed(a, true)}; got != want {
			t.Error(ip, got)
		}
	}
}

func TestParseTarget(t *testing.T) {
	got := parseTarget("va", "host va\nuser DESKTOP\\me\nhostname 203.0.113.7\nport 2222\nidentityfile ~/.ssh/id_ed25519\nuserknownhostsfile ~/.ssh/known_hosts ~/.ssh/known_hosts2\nproxycommand none\n", "/home/me")
	if got.address != "203.0.113.7:2222" || got.user != "me" || got.keys[0] != filepath.FromSlash("/home/me/.ssh/id_ed25519") || len(got.known) != 2 || got.unusable != nil {
		t.Errorf("%+v", got)
	}
	if got := splitPaths(`C:\Users\My Name/.ssh/known_hosts C:\Users\My Name/.ssh/known_hosts2`); len(got) != 2 || got[0] != `C:\Users\My Name/.ssh/known_hosts` {
		t.Errorf("%q", got)
	}
	if got := parseTarget("va", "hostname x\nuser a\nproxyjump gate\n", ""); got.unusable == nil {
		t.Error("a jump host was accepted")
	}
}

func TestProxyOf(t *testing.T) {
	for command, want := range map[string]string{
		`C:/cygwin64/bin/nc.exe -x 127.0.0.1:10808 -X 5 %h %p`:                    "127.0.0.1:10808 h:22",
		`"C:\Program Files\nc.exe" -X5 -x127.0.0.1:1 %h %p`:                       "127.0.0.1:1 h:22",
		`exec nc -v -w 10 -x localhost other 2222`:                                "localhost:1080 other:2222",
		`ncat --proxy 127.0.0.1:1 --proxy-type=socks5 %h %p`:                      "127.0.0.1:1 h:22",
		`"C:\Program Files\Git\mingw64\bin\connect.exe" -S 127.0.0.1:10808 %h %p`: "127.0.0.1:10808 h:22",
		`nc -X connect -x 127.0.0.1:1 %h %p`:                                      "",
		`nc -X 4 -x 127.0.0.1:1 %h %p`:                                            "",
		`nc -P me -x 127.0.0.1:1 %h %p`:                                           "",
		`ncat --proxy 127.0.0.1:1 %h %p`:                                          "",
		`nc %h %p`:                                                                "",
		`nc -x`:                                                                   "",
		`ssh -W %h:%p gate`:                                                       "",
		`cloudflared access ssh --hostname %h`:                                    "",
	} {
		via, address, ok := proxyOf(command, "h", "22")
		if got := strings.TrimSpace(via + " " + address); got != want || ok != (want != "") {
			t.Errorf("%s: %q", command, got)
		}
	}
}

// The server is only reached through a proxy, which also comes and goes.
func TestServerBehindProxy(t *testing.T) {
	s, web := start(t, ""), site(t)
	port := freePort(t)
	settings := filepath.Join(s.dir, "ssh_config")
	data, _ := os.ReadFile(settings)
	// The name can only be resolved by the proxy.
	known, _ := os.ReadFile(filepath.Join(s.dir, "known_hosts"))
	os.WriteFile(filepath.Join(s.dir, "known_hosts"), []byte(strings.Replace(string(known), "127.0.0.1", "hidden.invalid", 1)), 0o600)
	os.WriteFile(settings, fmt.Appendf([]byte(strings.Replace(string(data), "HostName 127.0.0.1", "HostName hidden.invalid", 1)),
		" ProxyCommand C:/cygwin64/bin/nc.exe -x 127.0.0.1:%d -X 5 %%h %%p\n", port), 0o600)
	var through atomic.Int32
	run := func() (stop func()) {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		p := newProxy(func(ctx context.Context, address string) (net.Conn, error) {
			through.Add(1)
			return net.Dial("tcp", strings.Replace(address, "hidden.invalid", "127.0.0.1", 1))
		})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { serve(ctx, l, p.handle); p.Close(); close(done) }()
		return func() { cancel(); <-done }
	}
	m := s.manager(t)
	waitFor(t, m, StatusFailed)
	if got := m.States()["a"].Error; !strings.Contains(got, fmt.Sprintf("the proxy at 127.0.0.1:%d does not answer", port)) {
		t.Error(got)
	}
	stop := run()
	waitFor(t, m, StatusOn)
	s.works(t, web)
	if through.Load() != 1 {
		t.Error("connections through the proxy:", through.Load())
	}
	stop()
	waitFor(t, m, StatusFailed)
	defer run()()
	waitFor(t, m, StatusOn)
	s.works(t, web)
}

func (d *direct) dialAny(ctx context.Context, address string) (net.Conn, error) {
	return d.dial(ctx, address, false)
}

// A tunnel of the ssh command, from before this program did the sharing.
func TestOldTunnelIsReplaced(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("only root sees which process holds a port")
	}
	s, web := start(t, ""), site(t)
	old := exec.Command("ssh", append(sshOptions, "-N", "-o", "ExitOnForwardFailure=yes", "-R", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:1", s.port), "my-server")...)
	if err := old.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { old.Process.Kill(); old.Wait() }()
	wait(t, "the old tunnel", func() bool { return listening(s.port) })
	waitFor(t, s.manager(t), StatusOn)
	s.works(t, web)
}
