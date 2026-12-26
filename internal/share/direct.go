package share

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
)

// direct reaches the internet through the real network adapter, whether or not
// the tunnel is up. Its sockets and its DNS lookups are tied to that adapter,
// so they cannot end up in the tunnel. Without an adapter it fails.
type direct struct {
	servers func() []netip.AddrPort // the adapters' DNS servers
	network tun.NetworkUpdateMonitor
	monitor tun.DefaultInterfaceMonitor

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	ips   []netip.Addr
	until time.Time
}

func newDirect(servers func() []netip.AddrPort, changed func()) (*direct, error) {
	d := &direct{servers: servers, cache: map[string]cached{}}
	var err error
	if d.network, err = tun.NewNetworkUpdateMonitor(logger.NOP()); err != nil {
		return nil, err
	}
	d.monitor, err = tun.NewDefaultInterfaceMonitor(d.network, logger.NOP(), tun.DefaultInterfaceMonitorOptions{InterfaceFinder: control.NewDefaultInterfaceFinder()})
	if err != nil {
		return nil, err
	}
	if err = d.network.Start(); err != nil {
		return nil, err
	}
	if err = d.monitor.Start(); err != nil {
		d.network.Close()
		return nil, err
	}
	// After Start, which finds the present adapter: that is not a change.
	d.monitor.RegisterCallback(func(*control.Interface, int) {
		d.forget() // another network may know names of its own
		changed()
	})
	return d, nil
}

func (d *direct) forget() {
	d.mu.Lock()
	defer d.mu.Unlock()
	clear(d.cache)
}

func (d *direct) Close() {
	if d.monitor != nil {
		d.monitor.Close()
		d.network.Close()
	}
}

var errNoNetwork = errors.New("this computer has no internet connection")

func (d *direct) dialer() (*net.Dialer, error) {
	n := &net.Dialer{Timeout: 10 * time.Second}
	if d.monitor != nil {
		adapter := d.monitor.DefaultInterface() // never a tunnel
		if adapter == nil {
			return nil, errNoNetwork
		}
		n.Control = control.BindToInterface(nil, adapter.Name, adapter.Index)
	}
	return n, nil
}

// dial connects to host:port over IPv4. With public set, it refuses addresses
// of this computer and its local network.
func (d *direct) dial(ctx context.Context, address string, public bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := d.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	n, err := d.dialer()
	if err != nil {
		return nil, err
	}
	err = fmt.Errorf("%s has no usable address", host)
	for _, ip := range ips {
		if !allowed(ip, public) {
			err = fmt.Errorf("%s is on this computer or its local network, which is not shared", host)
			continue
		}
		var c net.Conn
		if runtime.GOOS != "windows" && isOwn(ip) {
			// Never leaves this computer, and can't be reached through an adapter.
			n = &net.Dialer{Timeout: n.Timeout}
		}
		if c, err = n.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port)); err == nil {
			return c, nil
		}
	}
	return nil, err
}

// allowed is a variable for the tests.
var allowed = func(ip netip.Addr, public bool) bool {
	return ip.IsGlobalUnicast() && !(public && (ip.IsPrivate() || carrier.Contains(ip) || isOwn(ip)))
}

var carrier = netip.MustParsePrefix("100.64.0.0/10") // shared by an internet provider's customers

// isOwn matters where an adapter has a public address.
func isOwn(ip netip.Addr) bool {
	list, err := net.InterfaceAddrs()
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok {
			if own, ok := netip.AddrFromSlice(n.IP); ok && own.Unmap() == ip {
				return true
			}
		}
	}
	return err != nil
}

func (d *direct) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip = ip.Unmap(); !ip.Is4() {
			return nil, errors.New("only IPv4 is supported")
		}
		return []netip.Addr{ip}, nil
	}
	name := strings.ToLower(dns.Fqdn(host))
	d.mu.Lock()
	hit, ok := d.cache[name]
	d.mu.Unlock()
	if ok && time.Now().Before(hit.until) {
		return hit.ips, nil
	}
	n, err := d.dialer()
	if err != nil {
		return nil, err
	}
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	err = errors.New("no DNS server is known")
	for _, server := range d.servers() {
		if !server.Addr().Is4() {
			continue
		}
		var m *dns.Msg
		for _, network := range []string{"udp", "tcp"} {
			step, cancel := context.WithTimeout(ctx, 2*time.Second)
			m, _, err = (&dns.Client{Net: network, Dialer: n}).ExchangeContext(step, q, server.String())
			cancel()
			if err != nil || !m.Truncated {
				break
			}
		}
		if err != nil {
			continue
		}
		if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
			err = errors.New(dns.RcodeToString[m.Rcode])
			continue
		}
		ips, ttl := answers(m)
		if len(ips) == 0 {
			return nil, fmt.Errorf("%s was not found", host)
		}
		d.mu.Lock()
		if len(d.cache) > 2000 {
			clear(d.cache)
		}
		d.cache[name] = cached{ips, time.Now().Add(ttl)}
		d.mu.Unlock()
		return ips, nil
	}
	return nil, fmt.Errorf("look up %s: %w", host, err)
}

func answers(m *dns.Msg) (ips []netip.Addr, ttl time.Duration) {
	ttl = 5 * time.Minute
	for _, rr := range m.Answer {
		ttl = min(ttl, time.Duration(rr.Header().Ttl)*time.Second)
		if a, ok := rr.(*dns.A); ok {
			if ip, ok := netip.AddrFromSlice(a.A.To4()); ok {
				ips = append(ips, ip)
			}
		}
	}
	return ips, ttl
}
