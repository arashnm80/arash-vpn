package engine

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// directGuard keeps UDP from going out directly when no rule says so.
//
// The engine applies the rules to the first packet of a UDP port, and sends
// everything else from that port the same way for minutes, as calls need. For
// a direct port that is unsafe: the app may go on to other destinations, and
// after it closes the port, Windows may give the port to another app. So a
// direct port is checked again when either may have happened.
type directGuard struct {
	router   adapter.Router
	outbound adapter.OutboundManager
	dns      adapter.DNSRouter
	owner    func(source, destination netip.AddrPort) *adapter.ConnectionOwner // nil if unknown
}

func newDirectGuard(ctx context.Context, router adapter.Router, outbound adapter.OutboundManager, dns adapter.DNSRouter) (*directGuard, error) {
	searcher, err := process.NewSearcher(process.Config{})
	if err != nil {
		return nil, err
	}
	context.AfterFunc(ctx, func() { searcher.Close() })
	return &directGuard{router: router, outbound: outbound, dns: dns, owner: func(source, destination netip.AddrPort) *adapter.ConnectionOwner {
		info, err := process.FindProcessInfo(searcher, ctx, N.NetworkUDP, source, destination)
		if err != nil {
			return nil
		}
		return info
	}}, nil
}

func (g *directGuard) RoutedConnection(_ context.Context, conn net.Conn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	return conn
}

func (g *directGuard) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

func (g *directGuard) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) N.PacketConn {
	if outbound.Tag() != tagDirect {
		return conn
	}
	c := &directPacketConn{PacketConn: conn, guard: g, metadata: metadata, allowed: map[netip.AddrPort]bool{}, last: time.Now()}
	// The engine remembers the owner of a port for 200 ms, so it may have
	// taken this app for the one before. For DNS, look again at the first packet.
	if metadata.Destination.Port != 53 {
		c.allowed[metadata.Destination.AddrPort()] = true
	}
	return c
}

// direct tells whether the rules send a new flow from this app there directly.
func (g *directGuard) direct(m adapter.InboundContext, destination M.Socksaddr, owner *adapter.ConnectionOwner) bool {
	m.Destination, m.OriginDestination, m.RouteOriginalDestination = destination, M.Socksaddr{}, M.Socksaddr{}
	m.DestinationAddresses = nil
	m.ProcessInfo = owner
	m.IPVersion = 4
	if destination.IsIPv6() {
		m.IPVersion = 6
	}
	m.Protocol, m.Client = "", ""
	m.Domain, _ = g.dns.LookupReverseMapping(destination.Addr)
	for _, rule := range g.router.Rules() {
		m.ResetRuleCache()
		if !rule.Match(&m) {
			continue
		}
		switch action := rule.Action().(type) {
		case *R.RuleActionRoute:
			return action.Outbound == tagDirect
		case *R.RuleActionReject, *R.RuleActionHijackDNS:
			return false
		}
	}
	return g.outbound.Default().Tag() == tagDirect
}

type directPacketConn struct {
	N.PacketConn
	guard    *directGuard
	metadata adapter.InboundContext
	allowed  map[netip.AddrPort]bool
	last     time.Time
}

func (c *directPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if err == nil && !c.check(destination) {
		// This one packet is lost. The next one starts a new flow, to which
		// the engine applies the rules.
		return M.Socksaddr{}, net.ErrClosed
	}
	return destination, err
}

func (c *directPacketConn) check(destination M.Socksaddr) bool {
	now := time.Now()
	to := destination.AddrPort()
	idle := now.Sub(c.last) >= 50*time.Millisecond // time enough for another app to have been given the port
	if to.Port() == 53 {
		// Apps share resolvers, so the next owner of the port may well ask the
		// same one. Its queries must not leak even if it gets the port at once.
		idle = true
	}
	c.last = now
	known := c.allowed[to]
	if known && !idle {
		return true
	}
	owner := c.guard.owner(c.metadata.Source.AddrPort(), to)
	if before := c.metadata.ProcessInfo; known && owner != nil && before != nil && owner.ProcessPath == before.ProcessPath {
		return true
	}
	if !c.guard.direct(c.metadata, destination, owner) {
		return false
	}
	if owner != nil {
		c.metadata.ProcessInfo = owner
	}
	if !known {
		if len(c.allowed) >= 4096 {
			clear(c.allowed)
		}
		c.allowed[to] = true
	}
	return true
}
