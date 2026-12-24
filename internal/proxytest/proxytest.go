// Package proxytest checks what a SOCKS5 proxy can do.
package proxytest

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/arashnm80/arash-vpn/internal/config"
	"github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

type Result struct {
	TCP      bool   `json:"tcp"`
	TCPError string `json:"tcpError,omitempty"`
	Latency  int64  `json:"latency"` // milliseconds
	IP       string `json:"ip,omitempty"`
	Country  string `json:"country,omitempty"`
	UDP      bool   `json:"udp"`
	UDPError string `json:"udpError,omitempty"`
}

func Run(ctx context.Context, p config.Proxy) Result {
	var r Result
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := testTCP(ctx, p, &r); err != nil {
			r.TCPError = err.Error()
		} else {
			r.TCP = true
		}
	}()
	go func() {
		defer wg.Done()
		if err := testUDP(ctx, p); err != nil {
			r.UDPError = err.Error()
		} else {
			r.UDP = true
		}
	}()
	wg.Wait()
	return r
}

func testTCP(ctx context.Context, p config.Proxy, r *Result) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(p.URL()), DisableKeepAlives: true}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	r.Latency = time.Since(start).Milliseconds()
	for s := bufio.NewScanner(resp.Body); s.Scan(); {
		switch k, v, _ := strings.Cut(s.Text(), "="); k {
		case "ip":
			r.IP = v
		case "loc":
			r.Country = v
		}
	}
	return nil
}

// testUDP asks a public DNS server a question through UDP ASSOCIATE.
func testUDP(ctx context.Context, p config.Proxy) error {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort(p.Host, uint16(p.Port)), socks.Version5, p.Username, p.Password)
	conn, err := client.DialContext(ctx, "udp", M.ParseSocksaddr("1.1.1.1:53"))
	if err != nil {
		return fmt.Errorf("the proxy refused UDP: %w", err)
	}
	defer conn.Close()
	query, err := new(dns.Msg).SetQuestion("example.com.", dns.TypeA).Pack()
	if err != nil {
		return err
	}
	buf := make([]byte, 1500)
	for range 3 {
		if _, err = conn.Write(query); err != nil {
			return err
		}
		conn.SetReadDeadline(time.Now().Add(1800 * time.Millisecond))
		if _, err = conn.Read(buf); err == nil {
			return nil
		}
	}
	return fmt.Errorf("the proxy accepted UDP but no reply came back")
}
