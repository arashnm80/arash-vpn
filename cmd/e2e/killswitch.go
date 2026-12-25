package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Destinations nothing else uses, so a packet to one of them is from this test.
const (
	leakTCP = "198.51.100.77"
	leakUDP = "198.51.100.78"
	leakV6  = "2001:db8:77::1"
	leakDNS = "leakprobe" // part of every name looked up
	lanHost = "10.254.254.254"
	canary  = "198.51.100.99" // sent by the allowed proxy program
)

// tryToLeak stands for an ordinary app: it never stops sending.
func tryToLeak() {
	every := func(d time.Duration, f func(i int)) {
		go func() {
			for i := 0; ; i++ {
				go f(i)
				time.Sleep(d)
			}
		}()
	}
	dial := func(network, addr string) {
		if c, err := net.DialTimeout(network, addr, 2*time.Second); err == nil {
			c.SetDeadline(time.Now().Add(2 * time.Second))
			c.Write([]byte("hello\n"))
			io.Copy(io.Discard, c)
			c.Close()
		}
	}
	question := func(i int) []byte {
		q := new(dns.Msg)
		q.SetQuestion(fmt.Sprintf("%s-raw-%d.test.", leakDNS, i), dns.TypeA)
		b, _ := q.Pack()
		return b
	}
	every(30*time.Millisecond, func(int) { dial("tcp", leakTCP+":80") })
	every(100*time.Millisecond, func(int) { dial("tcp6", "["+leakV6+"]:80") })
	every(100*time.Millisecond, func(i int) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		net.DefaultResolver.LookupHost(ctx, fmt.Sprintf("%s-%d-%d.test", leakDNS, os.Getpid(), i)) // through the Windows DNS service
	})
	send := func(conn net.PacketConn, to string, data []byte) {
		if a, err := net.ResolveUDPAddr("udp", to); err == nil {
			conn.WriteTo(data, a)
		}
	}
	// One socket for the whole time, as in a call, and new ones.
	for _, network := range []string{"udp4", "udp6"} {
		conn, err := net.ListenPacket(network, ":0")
		if err != nil {
			continue
		}
		to := leakUDP + ":5000"
		if network == "udp6" {
			to = "[" + leakV6 + "]:5000"
		}
		go func() {
			for i := 0; ; i++ {
				send(conn, to, []byte("ping"))
				if network == "udp4" {
					send(conn, lanHost+":53", question(i)) // a router's DNS server
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}
	every(50*time.Millisecond, func(int) {
		if conn, err := net.ListenPacket("udp4", ":0"); err == nil {
			send(conn, leakUDP+":5001", []byte("ping"))
			send(conn, lanHost+":9", []byte("ping"))
			conn.Close()
		}
	})
	select {}
}

// classify names the test traffic in a packet that is on a real network
// adapter. Packets inside the tunnel have the tunnel's address as source.
func classify(p []byte) string {
	for _, start := range []int{14, 0} { // with and without an Ethernet header
		if len(p) < start+24 { // an IPv4 header and the ports
			continue
		}
		ip := p[start:]
		var src, dst netip.Addr
		var body []byte
		switch {
		case ip[0] == 0x45 && (start == 0 || p[12] == 8 && p[13] == 0):
			src, _ = netip.AddrFromSlice(ip[12:16])
			dst, _ = netip.AddrFromSlice(ip[16:20])
			body = ip[20:]
			if ip[9] != 6 && ip[9] != 17 {
				return ""
			}
		case ip[0]>>4 == 6 && len(ip) >= 44 && (start == 0 || p[12] == 0x86 && p[13] == 0xdd):
			src, _ = netip.AddrFromSlice(ip[8:24])
			dst, _ = netip.AddrFromSlice(ip[24:40])
			body = ip[40:]
			if ip[6] != 6 && ip[6] != 17 {
				return ""
			}
		default:
			continue
		}
		if len(body) < 4 || src.IsLoopback() ||
			netip.MustParsePrefix("172.19.88.0/30").Contains(src) || netip.MustParsePrefix("fdfe:dcba:9888::/126").Contains(src) {
			return ""
		}
		port := binary.BigEndian.Uint16(body[2:])
		switch {
		case port == 53 && bytes.Contains(bytes.ToLower(body), []byte(leakDNS+"-raw")):
			return "DNS to a router"
		case port == 53 && bytes.Contains(bytes.ToLower(body), []byte(leakDNS)):
			return "DNS"
		case dst == netip.MustParseAddr(leakTCP):
			return "TCP"
		case dst == netip.MustParseAddr(leakUDP):
			return "UDP"
		case dst == netip.MustParseAddr(leakV6):
			return "IPv6"
		case dst == netip.MustParseAddr(canary):
			return "allowed program"
		case dst == netip.MustParseAddr(lanHost) && port == 9:
			return "local network"
		}
		return ""
	}
	return ""
}

// readPcapng counts the test traffic in a capture.
func readPcapng(data []byte) (map[string]int, []string) {
	var details []string
	le := binary.LittleEndian
	seen := map[string]int{}
	for len(data) >= 12 {
		size := le.Uint32(data[4:])
		if size < 12 || int(size) > len(data) {
			break
		}
		if le.Uint32(data) == 6 && size >= 32 { // enhanced packet block
			if n := le.Uint32(data[20:]); 28+n <= size {
				if what := classify(data[28 : 28+n]); what != "" {
					seen[what]++
					if seen[what] <= 4 {
						at := time.UnixMicro(int64(uint64(le.Uint32(data[12:]))<<32 | uint64(le.Uint32(data[16:])))).UTC().Format("04:05.000")
						details = append(details, fmt.Sprintf("%s: %x: %s", what, data[28:28+min(n, 80)], at))
					}
				}
			}
		}
		data = data[size:]
	}
	return seen, details
}

func command(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		err = fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, out)
	}
	return string(out), err
}

func runKillSwitch(app string, rounds int) error {
	if runtime.GOOS != "windows" {
		return errors.New("this test needs Windows")
	}
	tmp, err := os.MkdirTemp("", "arash-killswitch-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	// The engine cannot look up names for direct sites when it was started by a short (8.3) path.
	if tmp, err = filepath.EvalSymlinks(tmp); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	copyTo := func(from, name string) (string, error) {
		data, err := os.ReadFile(from)
		if err != nil {
			return "", err
		}
		path := filepath.Join(tmp, name)
		return path, os.WriteFile(path, data, 0o755)
	}
	socksExe, err1 := copyTo(self, "SocksD.exe")
	leakExe, err2 := copyTo(self, "AppProxied.exe")
	vpnExe, err3 := copyTo(app, "arash-vpn.exe") // replaced later, as an update does
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	unblock := func() (string, error) {
		return command(vpnExe, "--unblock", "--headless", "--dir", filepath.Join(tmp, "data"))
	}
	defer unblock()

	// The test machine has no IPv6 internet. This gives it a route to a
	// router that does not exist, so that packets do reach the adapter.
	if _, err := command("powershell", "-NoProfile", "-Command", `$ErrorActionPreference='Stop'
$i=(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).ifIndex
New-NetIPAddress -InterfaceIndex $i -IPAddress 2001:db8:1::2 -PrefixLength 64 -PolicyStore ActiveStore | Out-Null
New-NetNeighbor -InterfaceIndex $i -IPAddress fe80::1234 -LinkLayerAddress 02-00-00-00-12-34 -State Permanent -PolicyStore ActiveStore | Out-Null
New-NetRoute -InterfaceIndex $i -DestinationPrefix 2001:db8::/32 -NextHop fe80::1234 -PolicyStore ActiveStore | Out-Null`); err != nil {
		return err
	}

	failed := 0
	check := func(name string, ok bool, detail any) {
		mark := "ok  "
		if !ok {
			mark = "FAIL"
			failed++
		}
		fmt.Printf("%s %-56s %s\n", mark, name, strings.ReplaceAll(strings.TrimSpace(fmt.Sprint(detail)), "\n", " | "))
	}
	get := func(program string, args ...string) string {
		out, _ := exec.Command(program, append([]string{"get"}, args...)...).CombinedOutput()
		return strings.TrimSpace(string(out))
	}

	log, err := os.Create(filepath.Join(tmp, "socks.log"))
	if err != nil {
		return err
	}
	defer log.Close()
	var socks *exec.Cmd
	startSocks := func() error {
		socks = exec.Command(socksExe, "socks", "127.0.0.1:18080")
		socks.Stdout, socks.Stderr = log, log
		return socks.Start()
	}
	stop := func(c *exec.Cmd) {
		if c != nil && c.Process != nil {
			c.Process.Kill()
			c.Wait()
		}
	}
	if err := startSocks(); err != nil {
		return err
	}
	defer func() { stop(socks) }()

	dir := filepath.Join(tmp, "data")
	os.MkdirAll(dir, 0o700)
	const lookedUp, other = "example.com", "example.org"
	cfg := map[string]any{
		"proxies":  []any{map[string]any{"id": "p", "name": "Test", "host": "127.0.0.1", "port": 18080, "udp": "socks5", "serverNames": []string{lookedUp}}},
		"rules":    []any{map[string]any{"id": "1", "enabled": true, "name": "direct site", "domains": []string{"github.com"}, "action": "direct"}},
		"default":  map[string]any{"action": "proxy"},
		"settings": map[string]any{"bypassLan": true, "remoteDns": "tcp://198.51.100.53", "logLevel": "info"},
	}
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), data, 0o600); err != nil {
		return err
	}

	var session struct{ Host, Token string }
	call := func(method, path string, body any) (string, error) {
		data, _ := json.Marshal(body)
		req, err := http.NewRequest(method, "http://"+session.Host+path, bytes.NewReader(data))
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
	vpnLog, err := os.Create(filepath.Join(tmp, "vpn.log"))
	if err != nil {
		return err
	}
	defer vpnLog.Close()
	var vpn *exec.Cmd
	startVPN := func(args ...string) error {
		vpn = exec.Command(vpnExe, append([]string{"--headless", "--dir", dir}, args...)...)
		vpn.Stdout, vpn.Stderr = vpnLog, vpnLog
		if err := vpn.Start(); err != nil {
			return err
		}
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if data, err := os.ReadFile(filepath.Join(dir, "session.json")); err == nil && json.Unmarshal(data, &session) == nil {
				if _, err := call("GET", "/api/state", nil); err == nil {
					return nil
				}
			}
		}
		return errors.New("the app did not start")
	}
	defer func() { stop(vpn) }()
	quit := func() error {
		if _, err := call("POST", "/api/quit", nil); err != nil {
			return err
		}
		return vpn.Wait()
	}
	waitOn := func() error {
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			if s, err := call("GET", "/api/state", nil); err == nil && strings.Contains(s, `"status":"on"`) {
				return nil
			}
		}
		return errors.New("the app did not connect")
	}
	connect := func() error { _, err := call("POST", "/api/connect", nil); return err }
	setKillSwitch := func(on bool) error {
		cfg["settings"].(map[string]any)["killSwitch"] = on
		_, err := call("PUT", "/api/config", cfg)
		return err
	}

	// record returns the test traffic that reached a network adapter.
	command("pktmon", "stop")
	command("pktmon", "filter", "remove")
	for _, f := range [][]string{{"-i", "198.51.100.0/24"}, {"-i", lanHost}, {"-i", "2001:db8:77::/48"}, {"-p", "53"}} {
		if _, err := command("pktmon", append([]string{"filter", "add"}, f...)...); err != nil {
			return err
		}
	}
	defer command("pktmon", "stop")
	n := 0
	var packets []string // of the last recording
	var timeline []string
	note := func(what string) { timeline = append(timeline, time.Now().UTC().Format("04:05.000 ")+what) }
	command("wevtutil", "sl", "Security", "/ms:400000000")
	command("auditpol", "/set", "/subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}", "/success:enable", "/failure:enable")
	audit := func(what, query, where string) { // the connections Windows allowed and blocked
		out, _ := command("powershell", "-NoProfile", "-Command", `Get-WinEvent -MaxEvents 4000 -LogName Security -FilterXPath "`+query+`" -ErrorAction Continue | % { $d=@{}; ([xml]$_.ToXml()).Event.EventData.Data | % { $d[$_.Name]=$_.'#text' }; $a=$d.Application -replace '.*\\',''; if (`+where+`) { "$($_.Id) $a $($d.Direction) $($d.SourceAddress) > $($d.DestAddress):$($d.DestPort) p$($d.Protocol) filter $($d.FilterRTID) layer $($d.LayerRTID)" } } | Group-Object | Sort-Object Count -Descending | Select-Object -First 14 | % { "$($_.Count) x $($_.Name)" }`)
		fmt.Println("     audit, "+what+":", strings.ReplaceAll(out, "\n", "\n       "))
	}
	record := func(f func() error) (map[string]int, error) {
		n++
		etl, pcap := filepath.Join(tmp, fmt.Sprintf("%d.etl", n)), filepath.Join(tmp, fmt.Sprintf("%d.pcapng", n))
		if _, err := command("pktmon", "start", "--capture", "--comp", "nics", "--pkt-size", "256", "--file-name", etl); err != nil {
			return nil, err
		}
		timeline = nil
		note("start")
		err := f()
		note("canary")
		exec.Command(socksExe, "get", "udp", canary+":9").Run()
		if _, stopErr := command("pktmon", "stop"); stopErr != nil {
			return nil, errors.Join(err, stopErr)
		}
		if err != nil {
			return nil, err
		}
		if _, err := command("pktmon", "etl2pcap", etl, "--out", pcap); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(pcap)
		seen, details := readPcapng(data)
		packets = details
		return seen, err
	}
	leaks := []string{"TCP", "UDP", "DNS", "DNS to a router", "IPv6"}
	protected := func(name string, f func() error) error {
		seen, err := record(f)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		clean := !slices.ContainsFunc(leaks, func(l string) bool { return seen[l] > 0 })
		check("nothing leaks: "+name, clean, seen)
		if !clean {
			for _, p := range packets {
				part := strings.Split(p, ": ")
				if !slices.Contains(leaks, part[0]) {
					continue
				}
				fmt.Println("     " + p)
			}
			audit("the leak", "*[EventData[Data[@Name='DestAddress']='198.51.100.78' and Data[@Name='SourceAddress']!='172.19.88.1']]", `$d.DestAddress -eq '198.51.100.78' -and $d.SourceAddress -ne '172.19.88.1'`)
			audit("blocked in the app", "*[System[EventID=5157 or EventID=5152]]", `$a -eq 'arash-vpn.exe' -and $_.Id -ne 5156`)
			log, _ := os.ReadFile(vpnLog.Name())
			to := map[string][]string{}
			for _, l := range strings.Split(string(log), "\n") {
				_, id, _ := strings.Cut(l, "[")
				_, id, _ = strings.Cut(id, "[")
				_, id, _ = strings.Cut(id, "m")
				id, _, _ = strings.Cut(id, "\x1b")
				if strings.Contains(l, "to "+leakUDP) || len(to[id]) > 0 {
					to[id] = append(to[id], l)
				}
				if strings.Contains(l, "outbound/direct") && len(to[id]) > 0 {
					fmt.Println("     engine: " + strings.Join(to[id], "\n        "))
				}
			}
			xml := filepath.Join(tmp, "f.xml")
			command("netsh", "wfp", "show", "filters", "file="+xml, "verbose=on")
			data, _ := os.ReadFile(xml)
			for i, item := range strings.Split(string(data), "<filterKey>{5f0c2")[1:] {
				if i < 2 {
					fmt.Printf("     filter %.900q\n", item)
				}
			}
			for _, e := range timeline {
				fmt.Println("     at", e)
			}
		}
		check("  and the recording worked", seen["allowed program"] > 0, "")
		return nil
	}

	leak := exec.Command(leakExe, "leak")
	if err := leak.Start(); err != nil {
		return err
	}
	defer stop(leak)

	// Without protection every kind of traffic must show up, or the rest proves nothing.
	seen, err := record(func() error { time.Sleep(4 * time.Second); return nil })
	if err != nil {
		return err
	}
	for _, l := range append(leaks, "allowed program", "local network") {
		check("unprotected traffic is recorded: "+l, seen[l] > 0, seen[l])
	}
	if failed > 0 {
		return errors.New("the recording does not work, so leaks would go unnoticed")
	}

	drops := func() { // what Windows itself says it dropped
		file := filepath.Join(tmp, "events.xml")
		command("netsh", "wfp", "show", "netevents", "file="+file, "timewindow=8")
		data, _ := os.ReadFile(file)
		shown := map[string]bool{}
		for _, item := range strings.Split(string(data), "<item>") {
			if !strings.Contains(item, "CLASSIFY_DROP") {
				continue
			}
			app := ""
			if _, rest, ok := strings.Cut(item, "<asString>"); ok {
				app, _, _ = strings.Cut(strings.ReplaceAll(rest, ".", ""), "</asString>")
			}
			field := func(name string) string {
				_, rest, _ := strings.Cut(item, "<"+name+">")
				v, _, _ := strings.Cut(rest, "</"+name+">")
				return v
			}
			line := fmt.Sprintf("     dropped: %s %s>%s:%s layer %s filter %s %s", field("ipProtocol"), field("localAddrV4"), field("remoteAddrV4"), field("remotePort"), field("layerId"), field("filterId"), app)
			if !shown[line] && len(shown) < 25 {
				shown[line] = true
				fmt.Println(line)
			}
		}
	}
	pause := func(d time.Duration) { time.Sleep(d) }
	works := func(when string) {
		out := get(leakExe, "tcp", "198.51.100.10:80")
		check("the proxy works "+when, strings.Contains(out, "PROXY tcp"), out)
		if !strings.Contains(out, "PROXY tcp") {
			drops()
		}
	}
	if err := startVPN(); err != nil {
		return err
	}
	if err := connect(); err != nil {
		return err
	}
	works("before the setting is on")
	if err := setKillSwitch(true); err != nil {
		return err
	}
	time.Sleep(time.Second) // packets that were already on their way

	works("while connected")
	out := get(leakExe, "udp", "198.51.100.10:5000")
	check("UDP works too", strings.Contains(out, "PROXY udp"), out)
	out = get(leakExe, "http", "https://github.com/robots.txt")
	check("a site with a Direct rule works", strings.Contains(out, "HTTP 200"), out)
	if !strings.Contains(out, "HTTP 200") {
		audit("the app", "*[System[EventID=5157 or EventID=5152]]", `$a -eq 'arash-vpn.exe' -and $d.DestAddress -notlike '127.*'`)
		log, _ := os.ReadFile(vpnLog.Name())
		n := 0
		for _, l := range strings.Split(string(log), "\n") {
			if strings.Contains(l, "github") && n < 14 {
				n++
				fmt.Println("     " + l)
			}
		}
	}

	replaceable := func() error { // the app deletes this once the old version has ended
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
			if _, err := os.Stat(vpnExe + ".old"); errors.Is(err, os.ErrNotExist) {
				return nil
			}
		}
		return errors.New("the old version was left behind")
	}
	steps := []struct {
		name string
		f    func() error
	}{
		{"connected", func() error { pause(3 * time.Second); return nil }},
		{"four reconnects", func() error {
			for range 4 {
				if err := connect(); err != nil {
					return err
				}
				pause(700 * time.Millisecond)
			}
			return nil
		}},
		{"update", func() error {
			// What the updater does: swap the file, end, start with --resume.
			if err := errors.Join(replaceable(), os.Rename(vpnExe, vpnExe+".old"), func() error { _, err := copyTo(app, "arash-vpn.exe"); return err }()); err != nil {
				return err
			}
			if err := quit(); err != nil {
				return err
			}
			if err := startVPN("--resume", "--connect=true"); err != nil {
				return err
			}
			return waitOn()
		}},
		{"killed process, then started again", func() error {
			stop(vpn)
			pause(4 * time.Second)
			if err := startVPN("--connect"); err != nil {
				return err
			}
			return waitOn()
		}},
		{"proxy stops while connected, and connecting fails", func() error {
			stop(socks)
			note("proxy stopped")
			pause(2 * time.Second)
			note("connecting")
			if connect() == nil {
				return errors.New("connected without a proxy")
			}
			note("failed")
			pause(time.Second)
			note("proxy starts")
			return startSocks()
		}},
		{"disconnected, and connecting fails", func() error {
			if _, err := call("POST", "/api/disconnect", nil); err != nil {
				return err
			}
			stop(socks)
			if connect() == nil {
				return errors.New("connected without a proxy")
			}
			pause(3 * time.Second)
			return startSocks()
		}},
	}
	for round := range rounds {
		if round > 0 {
			fmt.Println("round", round+1)
			if err := connect(); err != nil {
				return err
			}
			time.Sleep(time.Second)
		}
		for _, s := range steps {
			if only := os.Getenv("E2E_ONLY"); only != "" && !strings.Contains(s.name, only) {
				continue
			}
			if err := protected(s.name, s.f); err != nil {
				return err
			}
			if s.name != "disconnected, and connecting fails" {
				works("after: " + s.name)
			}
		}
	}

	// Disconnected and blocked: what must still work, and what must not.
	seen, err = record(func() error { pause(2 * time.Second); return nil })
	if err != nil {
		return err
	}
	check("the local network stays reachable", seen["local network"] > 0, seen)
	out = get(leakExe, "lookup", lookedUp)
	check("the proxy server's name can be found", strings.Contains(out, "FOUND"), out)
	out = get(leakExe, "lookup", other)
	check("other names can't", !strings.Contains(out, "FOUND"), out)
	out = get(socksExe, "http", "https://"+lookedUp)
	check("the proxy program reaches its server by name", strings.Contains(out, "HTTP 200"), out)
	out = get(leakExe, "http", "http://"+lookedUp)
	check("another app does not", !strings.Contains(out, "HTTP"), out)
	if err := connect(); err != nil {
		return err
	}
	works("after connecting again")

	if err := protected("quit", func() error {
		if err := quit(); err != nil {
			return err
		}
		pause(3 * time.Second)
		return nil
	}); err != nil {
		return err
	}
	filters := func() (persistent, boot int) { // as Windows lists them
		file := filepath.Join(tmp, "filters.xml")
		os.Remove(file)
		out, err := command("netsh", "wfp", "show", "filters", "file="+file, "verbose=on")
		data, _ := os.ReadFile(file)
		if i := strings.Index(strings.ToLower(string(data)), "arash"); i >= 0 {
			fmt.Printf("     sample: %.700q\n", data[max(0, i-200):])
		} else {
			fmt.Printf("     sample without a match, %d bytes: %.300q\n", len(data), data)
		}
		if err != nil || len(data) == 0 {
			fmt.Println("     netsh:", out, err)
			return -1, -1
		}
		for _, item := range strings.Split(string(data), "<filterKey>") {
			if strings.Contains(item, "Arash VPN: everything else") {
				if strings.Contains(item, "FWPM_FILTER_FLAG_PERSISTENT") {
					persistent++
				}
				if strings.Contains(item, "FWPM_FILTER_FLAG_BOOTTIME") {
					boot++
				}
			}
		}
		return persistent, boot
	}
	for _, k := range []string{"BootTime", "Persistent"} {
		out, _ := command("reg", "query", `HKLM\SYSTEM\CurrentControlSet\Services\BFE\Parameters\Policy\`+k+`\Filter`)
		fmt.Printf("     %s: %d entries, %d ours\n", k, strings.Count(out, "REG_"), strings.Count(strings.ToLower(out), "{5f0c2"))
	}
	kept, _ := filters()
	check("the filters are kept across restarts, in 4 layers", kept == 4, kept)
	file := filepath.Join(tmp, "boot.xml")
	out, err = command("netsh", "wfp", "show", "boottimepolicy", "file="+file)
	bootPolicy, _ := os.ReadFile(file)
	boot := bytes.Count(bootPolicy, []byte("Arash VPN: everything else"))
	check("and block while Windows starts, in 4 layers", boot == 4, fmt.Sprintf("%d %v %d bytes %s %.300s", boot, err, len(bootPolicy), out, bootPolicy))

	online := func(name string) {
		var out string
		for range 3 { // connections of the time before may have to be given up first
			if out = get(leakExe, "http", "https://"+other); strings.Contains(out, "HTTP 200") {
				break
			}
		}
		check(name, strings.Contains(out, "HTTP 200"), out)
	}
	if out, err := unblock(); err != nil {
		return fmt.Errorf("--unblock: %w %s", err, out)
	}
	online("--unblock brings the internet back")
	kept, boot = filters()
	check("no filter is left", kept == 0 && boot == 0, "")

	// The recovery script, which does not need the app.
	if err := startVPN(); err != nil {
		return err
	}
	if err := setKillSwitch(true); err != nil {
		return err
	}
	stop(vpn)
	out = get(leakExe, "http", "https://"+other)
	check("blocked again", !strings.Contains(out, "HTTP 200"), out)
	if out, err := command("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", filepath.Join(dir, "unblock.ps1")); err != nil {
		return fmt.Errorf("unblock.ps1: %w %s", err, out)
	}
	online("unblock.ps1 brings the internet back")

	// Turning the setting off in the app.
	if err := startVPN(); err != nil { // the setting is still on
		return err
	}
	out = get(leakExe, "http", "https://"+other)
	check("the setting is applied at start", !strings.Contains(out, "HTTP 200"), out)
	if err := setKillSwitch(false); err != nil {
		return err
	}
	online("turning the setting off brings the internet back")
	kept, boot = filters()
	check("no filter is left", kept == 0 && boot == 0, "")
	rule, _ := command("reg", "query", `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`)
	check("no DNS rule is left", !strings.Contains(rule, "5f0c1003"), "")
	if failed > 0 {
		logs, _ := call("GET", "/api/logs?since=0", nil)
		fmt.Println(logs)
		return fmt.Errorf("%d checks failed", failed)
	}
	return quit()
}
