package killswitch

import (
	"context"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// ResolverAddress is on loopback, away from 127.0.0.1 where another local DNS
// server may already be listening.
var ResolverAddress = netip.MustParseAddrPort("127.88.19.53:53")

// Resolver looks up the proxy server's names while other DNS is blocked. It
// asks the network's DNS servers from this process, which is allowed out, and
// refuses every other name.
type Resolver struct {
	names   atomic.Pointer[[]string]
	servers func() []netip.AddrPort
	udp     *dns.Server
	tcp     *dns.Server
}

func StartResolver(tunnel []netip.Prefix) (*Resolver, error) {
	return startResolver(ResolverAddress.String(), func() []netip.AddrPort { return SystemServers(tunnel) })
}

func startResolver(address string, servers func() []netip.AddrPort) (*Resolver, error) {
	r := &Resolver{servers: servers}
	r.SetNames(nil)
	r.udp = &dns.Server{Addr: address, Net: "udp", Handler: r}
	r.tcp = &dns.Server{Addr: address, Net: "tcp", Handler: r}
	for _, s := range []*dns.Server{r.udp, r.tcp} {
		result := make(chan error, 2)
		s.NotifyStartedFunc = func() { result <- nil }
		go func() { result <- s.ListenAndServe() }()
		if err := <-result; err != nil {
			r.Close()
			return nil, err
		}
	}
	return r, nil
}

func (r *Resolver) SetNames(names []string) { r.names.Store(&names) }

func (r *Resolver) Close() {
	r.udp.Shutdown()
	r.tcp.Shutdown()
}

func (r *Resolver) allowed(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, n := range *r.names.Load() {
		if name == n || n[0] == '.' && strings.HasSuffix(name, n) {
			return true
		}
	}
	return false
}

func (r *Resolver) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	answer := func(code int) {
		m := new(dns.Msg)
		m.SetRcode(q, code)
		w.WriteMsg(m)
	}
	if len(q.Question) != 1 || !r.allowed(q.Question[0].Name) {
		answer(dns.RcodeRefused)
		return
	}
	network := w.LocalAddr().Network()
	for _, server := range r.servers() {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		m, _, err := (&dns.Client{Net: network}).ExchangeContext(ctx, q, server.String())
		cancel()
		if err == nil && (m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError) {
			w.WriteMsg(m)
			return
		}
	}
	answer(dns.RcodeServerFailure)
}
