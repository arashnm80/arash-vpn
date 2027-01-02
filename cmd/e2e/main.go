// Command e2e tests a built arash-vpn executable with real traffic.
//
// It starts a stand-in SOCKS5 server that answers on behalf of a reserved
// address range (198.51.100.0/24), then copies itself under several program
// names and checks where each one's traffic ends up. It needs administrator
// rights and takes over the computer's network while it runs.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

var fakeNet = netip.MustParsePrefix("198.51.100.0/24")

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "socks":
			serveSocks(os.Args[2])
			return
		case "leak":
			tryToLeak()
			return
		case "get":
			if err := client(os.Args[2:]); err != nil {
				fmt.Println("FAIL", err)
			}
			return
		}
	}
	rounds := flag.Int("rounds", 1, "how often to repeat the parts of -killswitch that look for leaks, and the adapter failures of -recovery")
	killSwitch := flag.Bool("killswitch", false, "test that nothing leaves outside the tunnel (Windows only)")
	app := flag.String("app", "", "arash-vpn executable")
	online := flag.Bool("online", false, "also test against the real internet")
	recovery := flag.Bool("recovery", false, "test that connections come back after crashes, sleep and network changes")
	cores := flag.String("cores", "", "folder with v2rayN's cores (its bin folder): test with those as the proxy")
	flag.Parse()
	test := func() error { return run(*app, *online) }
	if *killSwitch {
		test = func() error { return runKillSwitch(*app, *rounds) }
	}
	if *recovery {
		test = func() error { return runRecovery(*app, *online, *rounds) }
	}
	if *cores != "" {
		test = func() error { return runCores(*app, *cores) }
	}
	if err := test(); err != nil {
		fmt.Println("E2E FAILED:", err)
		os.Exit(1)
	}
	fmt.Println("E2E PASSED")
}

// ---- traffic generator, run as separate programs ----

func client(a []string) error {
	kind, target := a[0], a[1]
	switch kind {
	case "tcp":
		conn, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprint(conn, "hello\n")
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			return err
		}
		fmt.Print(line)
	case "tls": // sends a ClientHello for a[2] and expects any answer
		conn, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		conn.Write(clientHello(a[2]))
		buf := make([]byte, 200)
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		fmt.Print(string(buf[:n]))
	case "udp":
		// Like a call: one socket, several peers, and quiet moments.
		var local *net.UDPAddr
		if port, rest, ok := strings.Cut(target, "@"); ok {
			n, _ := strconv.Atoi(port)
			local, target = &net.UDPAddr{Port: n}, rest
		}
		conn, err := net.ListenUDP("udp4", local)
		if err != nil {
			return err
		}
		defer conn.Close()
		buf := make([]byte, 2048)
		for i, t := range strings.Split(target, ",") {
			t, quiet := strings.CutPrefix(t, "send:")
			pause := time.Duration(0)
			if rest, ok := strings.CutPrefix(t, "wait:"); ok {
				t, pause = rest, 13*time.Second
			}
			time.Sleep(pause)
			addr, err := net.ResolveUDPAddr("udp4", t)
			if err != nil {
				return err
			}
			if quiet {
				conn.WriteToUDP([]byte("ping"), addr)
				time.Sleep(200 * time.Millisecond) // the sender must be known before it is gone
				continue
			}
			var n int
			for range 3 {
				conn.WriteToUDP([]byte("ping"), addr)
				conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
				var from *net.UDPAddr
				if n, from, err = conn.ReadFromUDP(buf); err == nil {
					if from.String() != addr.String() {
						return fmt.Errorf("reply %d came from %s, not %s", i, from, addr)
					}
					break
				}
			}
			if err != nil {
				return fmt.Errorf("packet %d: %w", i, err)
			}
			fmt.Println(string(buf[:n]))
		}
	case "dns", "dns6": // one socket, several DNS servers; dns6 uses one for both IP versions
		network, local := "udp4", &net.UDPAddr{}
		if kind == "dns6" {
			network = "udp"
		}
		if port, rest, ok := strings.Cut(target, "@"); ok {
			local.Port, _ = strconv.Atoi(port)
			target = rest
		}
		conn, err := net.ListenUDP(network, local)
		if err != nil {
			return err
		}
		defer conn.Close()
		for i, t := range strings.Split(target, ",") {
			addr, err := net.ResolveUDPAddr("udp4", t)
			if err != nil {
				return err
			}
			fmt.Println(t, askDNS(conn, addr, uint16(i+1)))
		}
	case "stun": // two real servers must see the same address, as in a call
		conn, err := net.ListenUDP("udp4", nil)
		if err != nil {
			return err
		}
		defer conn.Close()
		seen := ""
		for i, name := range strings.Split(target, ",") {
			addr, err := net.ResolveUDPAddr("udp4", name)
			if err != nil {
				return err
			}
			mapped, err := stun(conn, addr)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if i > 0 && mapped != seen {
				return fmt.Errorf("%s saw another port", name)
			}
			seen = mapped
		}
		fmt.Println("STUN OK")
	case "download":
		start := time.Now()
		conn, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		n, _ := io.Copy(io.Discard, conn)
		fmt.Printf("%d MB at %.0f Mbit/s\n", n>>20, float64(n)*8/1e6/time.Since(start).Seconds())
	case "lookup":
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupHost(ctx, target)
		if err != nil {
			return err
		}
		fmt.Println("FOUND", addrs)
	case "http":
		resp, err := (&http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{}}).Get(target)
		if err != nil {
			return err
		}
		resp.Body.Close()
		fmt.Println("HTTP", resp.StatusCode)
	}
	return nil
}

// askDNS asks for a name that only real DNS servers know, and not fakeDNS.
func askDNS(conn *net.UDPConn, server *net.UDPAddr, id uint16) string {
	q := new(dns.Msg)
	q.SetQuestion("iana.org.", dns.TypeA)
	q.Id = id
	data, _ := q.Pack()
	buf := make([]byte, 2048)
	for range 3 {
		conn.WriteToUDP(data, server)
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				break
			}
			if a := new(dns.Msg); a.Unpack(buf[:n]) == nil && a.Id == id {
				if len(a.Answer) > 0 {
					return "REAL"
				}
				return "HIJACKED"
			}
		}
	}
	return "NOTHING"
}

func clientHello(name string) []byte {
	be := binary.BigEndian
	sni := append([]byte{0}, be.AppendUint16(nil, uint16(len(name)))...)
	sni = append(sni, name...)
	list := append(be.AppendUint16(nil, uint16(len(sni))), sni...)
	ext := append([]byte{0, 0}, be.AppendUint16(nil, uint16(len(list)))...)
	ext = append(ext, list...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0)
	body = append(body, be.AppendUint16(nil, uint16(len(ext)))...)
	body = append(body, ext...)
	hs := append([]byte{1, 0}, be.AppendUint16(nil, uint16(len(body)))...)
	hs = append(hs, body...)
	return append([]byte{22, 3, 1}, append(be.AppendUint16(nil, uint16(len(hs))), hs...)...)
}

// ---- stand-in SOCKS5 server ----

func serveSocks(listen string) {
	l, err := net.Listen("tcp", listen)
	if err != nil {
		panic(err)
	}
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			if err := socksConn(conn); err != nil && !errors.Is(err, io.EOF) {
				fmt.Println("socks:", err)
			}
		}()
	}
}

func readAddr(r io.Reader) (string, error) {
	var t [1]byte
	if _, err := io.ReadFull(r, t[:]); err != nil {
		return "", err
	}
	size := map[byte]int{1: 4, 4: 16}[t[0]]
	if t[0] == 3 {
		var n [1]byte
		io.ReadFull(r, n[:])
		size = int(n[0])
	}
	b := make([]byte, size+2)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	host := string(b[:size])
	if t[0] != 3 {
		host = net.IP(b[:size]).String()
	}
	return net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(b[size:]))), nil
}

func isFake(addr string) bool {
	a, err := netip.ParseAddrPort(addr)
	return err == nil && (fakeNet.Contains(a.Addr()) || a.Addr() == netip.MustParseAddr("2.144.0.1"))
}

func socksConn(conn net.Conn) error {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, make([]byte, head[1])); err != nil {
		return err
	}
	conn.Write([]byte{5, 0})
	req := make([]byte, 3)
	if _, err := io.ReadFull(conn, req); err != nil {
		return err
	}
	target, err := readAddr(conn)
	if err != nil {
		return err
	}
	if req[1] == 3 {
		return socksUDP(conn)
	}
	ok := []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	if !isFake(target) {
		up, err := net.DialTimeout("tcp", target, 8*time.Second)
		if err != nil {
			conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return fmt.Errorf("dial %s: %w", target, err)
		}
		defer up.Close()
		fmt.Println("tcp", target)
		conn.Write(ok)
		go func() { io.Copy(up, conn); up.(*net.TCPConn).CloseWrite() }()
		io.Copy(conn, up)
		return nil
	}
	fmt.Println("tcp", target)
	conn.Write(ok)
	switch {
	case strings.HasSuffix(target, ":53"):
		return fakeDNS(conn)
	case strings.HasSuffix(target, ":9000"):
		chunk := make([]byte, 128<<10)
		for range 8 * 512 {
			if _, err := conn.Write(chunk); err != nil {
				return err
			}
		}
		return nil
	}
	buf := make([]byte, 4096)
	if _, err := conn.Read(buf); err != nil {
		return err
	}
	fmt.Fprintf(conn, "PROXY tcp %s\n", target)
	return nil
}

// fakeDNS knows proxied.test, blocked.test and shared.test.
func fakeDNS(conn net.Conn) error {
	for {
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return err
		}
		raw := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, raw); err != nil {
			return err
		}
		q, a := new(dns.Msg), new(dns.Msg)
		if err := q.Unpack(raw); err != nil {
			return err
		}
		a.SetReply(q)
		ip := map[string]string{"proxied.test.": "198.51.100.10", "blocked.test.": "198.51.100.11"}[q.Question[0].Name]
		if ip == "" {
			a.Rcode = dns.RcodeNameError
		} else if q.Question[0].Qtype == dns.TypeA {
			rr, _ := dns.NewRR(q.Question[0].Name + " 60 IN A " + ip)
			a.Answer = append(a.Answer, rr)
		}
		out, _ := a.Pack()
		conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
	}
}

func socksUDP(control net.Conn) error {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer relay.Close()
	fmt.Println("udp associate")
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1}
	control.Write(binary.BigEndian.AppendUint16(reply, uint16(relay.LocalAddr().(*net.UDPAddr).Port)))
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			r := bytes.NewReader(buf[3:n])
			target, err := readAddr(r)
			if err != nil || !isFake(target) {
				continue
			}
			header := bytes.Clone(buf[:n-r.Len()])
			fmt.Println("udp", target, "session", relay.LocalAddr())
			relay.WriteToUDP(append(header, "PROXY udp "+target...), from)
		}
	}()
	io.Copy(io.Discard, control)
	return nil
}

// ---- the test itself ----

func run(app string, online bool) error {
	tmp, err := os.MkdirTemp("", "arash-e2e-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	self, err := os.Executable()
	if err != nil {
		return err
	}
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	for _, name := range []string{"SocksD", "AppProxied", "AppBlocked", "AppDirect", "AppTunnel"} {
		data, err := os.ReadFile(self)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tmp, name+ext), data, 0o755); err != nil {
			return err
		}
	}
	get := func(program string, args ...string) string {
		out, _ := exec.Command(filepath.Join(tmp, program+ext), append([]string{"get"}, args...)...).CombinedOutput()
		return strings.TrimSpace(string(out))
	}

	const listen = "127.0.0.1:18080"
	log, err := os.Create(filepath.Join(tmp, "socks.log"))
	if err != nil {
		return err
	}
	defer log.Close()
	socks := exec.Command(filepath.Join(tmp, "SocksD"+ext), "socks", listen)
	socks.Stdout, socks.Stderr = log, log
	if err := socks.Start(); err != nil {
		return err
	}
	defer func() { socks.Process.Kill(); socks.Wait() }()
	socksLog := func() string { b, _ := os.ReadFile(log.Name()); return string(b) }

	sshd, cleanSSH, err := startSSH()
	if err != nil {
		return err
	}
	defer cleanSSH()
	dir := filepath.Join(tmp, "data")
	os.MkdirAll(dir, 0o700)
	cfg := `{
	  "proxies": [{"id":"p","name":"Test","host":"127.0.0.1","port":18080,"udp":"socks5"},
	              {"id":"q","name":"No UDP","host":"127.0.0.1","port":18080,"udp":"block"}],
	  "rules": [
	    {"id":"1","enabled":true,"name":"block app","apps":["appblocked"],"action":"block"},
	    {"id":"2","enabled":true,"name":"direct app","apps":["AppDirect"],"action":"direct"},
	    {"id":"3","enabled":true,"name":"block domain","domains":["blocked.test"],"action":"block"},
	    {"id":"4","enabled":true,"name":"block ip","ips":["198.51.100.60-198.51.100.70"],"action":"block"},
	    {"id":"5","enabled":true,"name":"no udp","ips":["198.51.100.80"],"action":"proxy","proxyId":"q"},
	    {"id":"6","enabled":` + fmt.Sprint(online) + `,"name":"iran","countries":["IR"],"action":"block"},
	    {"id":"7","enabled":true,"name":"direct site","domains":["github.com"],"action":"direct"},
	    {"id":"8","enabled":true,"name":"dns tunnel","apps":["AppTunnel"],"action":"direct","directDns":true}
	  ],
	  "shares": [
	    {"id":"d","enabled":true,"server":"ssh://tester@` + sshd.address + `","port":18091,"exit":"direct"},
	    {"id":"v","enabled":true,"server":"ssh://tester@` + sshd.address + `","port":18092,"exit":"proxy","proxyId":"p"}
	  ],
	  "default": {"action":"proxy"},
	  "settings": {"bypassLan":true,"remoteDns":"tcp://198.51.100.53","logLevel":"info","directPort":18090}
	}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(cfg), 0o600); err != nil {
		return err
	}
	vpn := exec.Command(app, "--headless", "--dir", dir)
	vpn.Stdout = os.Stdout
	if err := vpn.Start(); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- vpn.Wait() }()
	defer vpn.Process.Kill()

	var session struct{ Host, Token string }
	call := func(method, path string) (string, error) {
		req, err := http.NewRequest(method, "http://"+session.Host+path, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("X-Token", session.Token)
		resp, err := (&http.Client{Timeout: time.Minute, Transport: &http.Transport{}}).Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			return string(b), fmt.Errorf("%s %s: %s %s", method, path, resp.Status, b)
		}
		return string(b), nil
	}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if data, err := os.ReadFile(filepath.Join(dir, "session.json")); err == nil && json.Unmarshal(data, &session) == nil {
			if _, err := call("GET", "/api/state"); err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			return errors.New("the app did not start")
		}
	}

	failed := 0
	check := func(name, got string, ok bool) {
		mark := "ok  "
		if !ok {
			mark = "FAIL"
			failed++
		}
		fmt.Printf("%s %-48s %s\n", mark, name, strings.ReplaceAll(got, "\n", " | "))
	}
	contains := func(name, got, want string) { check(name, got, strings.Contains(got, want)) }
	refused := func(name, got string) {
		check(name, got, strings.Contains(got, "FAIL") && !strings.Contains(got, "PROXY"))
	}

	// Something on the real network may answer, so only the proxy's reply counts.
	notProxied := func(name, got string) { check(name, got, got != "" && !strings.Contains(got, "PROXY")) }

	start := time.Now()
	if out, err := call("POST", "/api/connect"); err != nil {
		logs, _ := call("GET", "/api/logs?since=0")
		return fmt.Errorf("connect: %s\n%s", out, logs)
	}
	fmt.Printf("connected in %v\n", time.Since(start).Round(time.Millisecond))

	contains("TCP goes through the proxy", get("AppProxied", "tcp", "198.51.100.10:80"), "PROXY tcp 198.51.100.10:80")
	contains("UDP goes through the proxy", get("AppProxied", "udp", "198.51.100.10:5000"), "PROXY udp 198.51.100.10:5000")
	contains("names are resolved through the proxy", get("AppProxied", "tcp", "proxied.test:80"), "PROXY tcp 198.51.100.10:80")
	refused("app rule blocks TCP", get("AppBlocked", "tcp", "198.51.100.20:80"))
	refused("app rule blocks UDP", get("AppBlocked", "udp", "198.51.100.20:5000"))
	notProxied("direct app does not use the proxy (TCP)", get("AppDirect", "tcp", "198.51.100.30:80"))
	notProxied("direct app does not use the proxy (UDP)", get("AppDirect", "udp", "198.51.100.30:5000"))
	for _, ip := range []string{"198.51.100.20", "198.51.100.30"} {
		check("proxy never saw "+ip, "", !strings.Contains(socksLog(), ip))
	}
	refused("domain rule, by DNS name", get("AppProxied", "tcp", "blocked.test:80"))
	refused("domain rule, by TLS name", get("AppProxied", "tls", "198.51.100.10:443", "www.blocked.test"))
	contains("other TLS names pass", get("AppProxied", "tls", "198.51.100.10:443", "ok.test"), "PROXY tcp")
	refused("IP range rule", get("AppProxied", "tcp", "198.51.100.66:80"))
	contains("just outside the range", get("AppProxied", "tcp", "198.51.100.71:80"), "PROXY tcp")
	refused("proxy with UDP off blocks UDP", get("AppProxied", "udp", "198.51.100.80:5000"))
	contains("proxy with UDP off passes TCP", get("AppProxied", "tcp", "198.51.100.80:80"), "PROXY tcp")

	working := false
	shares := ""
	for end := time.Now().Add(20 * time.Second); !working && time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		var s struct {
			Shares map[string]struct{ Status, Error string }
		}
		out, _ := call("GET", "/api/state")
		json.Unmarshal([]byte(out), &s)
		shares = fmt.Sprint(s.Shares)
		working = s.Shares["d"].Status == "on" && s.Shares["v"].Status == "on" && s.Shares["local"].Status == "on"
	}
	check("both shares and the direct proxy run", shares, working)
	adapter, _, _ := net.SplitHostPort(sshd.address)
	from, _ := sshd.from.Load().(string)
	check("SSH goes around the tunnel", from, strings.HasPrefix(from, adapter+":"))
	reply := through(18092, "http://198.51.100.11")
	check("the VPN share uses the proxy", reply, strings.Contains(socksLog(), "tcp 198.51.100.11:80"))
	for port, ip := range map[int]string{18090: "198.51.100.12", 18091: "198.51.100.13"} {
		notProxied(fmt.Sprintf("port %d goes direct", port), through(port, "http://"+ip))
		check("proxy never saw "+ip, "", !strings.Contains(socksLog(), ip))
	}
	contains("servers can't reach this computer", through(18091, "http://"+session.Host), "host unreachable")
	contains("nor by its network address", through(18091, "http://"+sshd.address), "host unreachable")
	if online {
		for _, port := range []int{18090, 18091} {
			contains(fmt.Sprintf("port %d reaches the internet by name", port), through(port, "http://example.com"), "HTTP 200")
		}
		check("the proxy never saw that name", "", !strings.Contains(socksLog(), "example.com"))
	}

	call1 := get("AppProxied", "udp", "198.51.100.40:3478,198.51.100.41:19302,wait:198.51.100.40:3478")
	check("call-like UDP: two peers, 13 s pause", call1, strings.Count(call1, "PROXY udp") == 3)
	sessions := map[string]bool{} // of the call only; Windows sends UDP of its own
	for _, l := range strings.Split(socksLog(), "\n") {
		if strings.HasPrefix(l, "udp 198.51.100.4") {
			_, session, _ := strings.Cut(l, " session ")
			sessions[session] = true
		}
	}
	check("the call kept one proxy session", fmt.Sprint(len(sessions)), len(sessions) == 1)

	contains("a port that was direct to the LAN is not for the internet", get("AppProxied", "udp", "send:10.254.254.254:9,198.51.100.42:5000"), "PROXY udp 198.51.100.42:5000")
	get("AppDirect", "udp", "45678@send:198.51.100.43:5000,send:198.51.100.44:5000")
	contains("nor is a direct app's port for the next app", get("AppProxied", "udp", "45678@198.51.100.43:5000"), "PROXY udp 198.51.100.43:5000")
	check("the direct app stayed direct", "", !strings.Contains(socksLog(), "udp 198.51.100.44"))

	conns, _ := call("GET", "/api/connections")
	check("connection list names the app", "", strings.Contains(conns, "AppProxied"))
	speed := get("AppProxied", "download", "198.51.100.90:9000")
	contains("throughput", speed, "512 MB")
	fmt.Println("     app memory:", memory(vpn.Process.Pid))

	if online {
		refused("country rule blocks an Iranian address", get("AppProxied", "tcp", "2.144.0.1:80"))
		contains("direct site reaches the internet", get("AppProxied", "http", "https://github.com/robots.txt"), "HTTP 200")
		conns, _ := call("GET", "/api/connections")
		check("and does so directly", "", strings.Contains(conns, `"rule":"direct site","action":"direct"`))

		const servers = "8.8.8.8:53,1.1.1.1:53,9.9.9.9:53,8.8.4.4:53,1.0.0.1:53"
		for _, kind := range []string{"dns", "dns6"} {
			out := get("AppTunnel", kind, servers)
			check("an app with direct DNS reaches every server, "+kind, out, strings.Count(out, "REAL") == 5)
			out = get("AppProxied", kind, servers)
			check("another app's DNS stays in the tunnel, "+kind, out, strings.Count(out, "HIJACKED") == 5)
		}
		contains("so does the DNS of another direct app", get("AppDirect", "dns", "8.8.8.8:53"), "HIJACKED")
		contains("ordinary lookups of the DNS app do too", get("AppTunnel", "dns", "172.19.88.2:53"), "HIJACKED")
		for i := range 5 {
			address := fmt.Sprintf("%d@8.8.8.8:53", 25679+i)
			contains("direct DNS from a given port", get("AppTunnel", "dns", address), "REAL")
			out := get("AppProxied", "dns", address)
			check("the next app on that port does not get it", out, out != "" && !strings.Contains(out, "REAL"))
		}
		conns, _ = call("GET", "/api/connections")
		check("direct DNS is listed under its rule", "", strings.Contains(conns, `:53","rule":"dns tunnel","action":"direct"`))
	}

	if _, err := call("POST", "/api/disconnect"); err != nil {
		return err
	}
	notProxied("nothing is tunnelled after disconnect", get("AppProxied", "tcp", "198.51.100.10:80"))
	if online {
		contains("internet works after disconnect", get("AppProxied", "http", "https://github.com/robots.txt"), "HTTP 200")
	}
	if _, err := call("POST", "/api/connect"); err != nil {
		return fmt.Errorf("reconnect: %w", err)
	}
	contains("reconnect works", get("AppProxied", "tcp", "198.51.100.10:80"), "PROXY tcp")

	var totals []struct {
		Name            string
		Download, Count int64
	}
	stats, _ := call("GET", "/api/statistics?days=1&by=app&route=Test")
	json.Unmarshal([]byte(stats), &totals)
	counted := false
	for _, t := range totals {
		counted = counted || strings.Contains(t.Name, "AppProxied") && t.Download >= 512<<20 && t.Download < 600<<20 && t.Count > 5
	}
	check("statistics count each app's traffic once", fmt.Sprint(totals), counted)

	logs, _ := call("GET", "/api/logs?since=0")
	call("POST", "/api/quit")
	select {
	case <-exited:
	case <-time.After(15 * time.Second):
		failed++
		fmt.Println("FAIL the app did not quit")
	}
	for _, port := range []int{18090, 18091, 18092} {
		time.Sleep(300 * time.Millisecond)
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			c.Close()
		}
		check(fmt.Sprintf("port %d is closed after quitting", port), "", err != nil)
	}
	if failed > 0 {
		var lines []struct{ Level, Text string }
		json.Unmarshal([]byte(logs), &lines)
		for _, l := range lines {
			fmt.Println(l.Level, l.Text)
		}
		fmt.Println("---- socks log\n" + socksLog())
		return fmt.Errorf("%d checks failed", failed)
	}
	return nil
}

func memory(pid int) string {
	if runtime.GOOS == "windows" {
		out, _ := exec.Command("powershell", "-NoProfile", "-Command",
			fmt.Sprintf("$p=Get-Process -Id %d; '{0:N0} MB working set, {1:N0} MB private' -f ($p.WorkingSet64/1MB),($p.PrivateMemorySize64/1MB)", pid)).Output()
		return strings.TrimSpace(string(out))
	}
	data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(l, "VmRSS") {
			return l
		}
	}
	return ""
}
