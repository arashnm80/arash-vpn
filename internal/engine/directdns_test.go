package engine

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/arashnm80/arash-vpn/internal/config"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

const (
	tunnelApp = `C:\dns\tunnel.exe`
	otherApp  = `C:\x\other.exe`
)

func dnsConfig(change func(r *config.Rule)) *config.Config {
	c := testConfig()
	r := config.Rule{ID: "9", Name: "dns tunnel", Enabled: true, Apps: []string{"tunnel.exe"}, Action: "direct", DirectDNS: true}
	change(&r)
	c.Rules = append([]config.Rule{r}, c.Rules[0]) // no lists, which would have to be downloaded
	return c
}

func routeRules(c *config.Config) ([]object, []string) {
	out := compile(c, environment{hasIPv6: true, ruleSetFile: func(s string) string { return s }})
	return out.options["route"].(object)["rules"].([]object), out.ruleNames
}

func TestDirectDNSRules(t *testing.T) {
	plain := dnsConfig(func(r *config.Rule) { r.DirectDNS = false })
	want, wantNames := routeRules(plain)
	for name, change := range map[string]func(*config.Rule){
		"disabled": func(r *config.Rule) { r.Enabled = false },
		"proxy":    func(r *config.Rule) { r.Action = "proxy" },
		"block":    func(r *config.Rule) { r.Action = "block" },
		"no apps":  func(r *config.Rule) { r.Apps, r.IPs = nil, []string{"8.8.8.8"} },
	} {
		// Not validated, so that compile has to be careful by itself.
		with := dnsConfig(change)
		got, _ := routeRules(with)
		with.Rules[0].DirectDNS = false
		if without, _ := routeRules(with); !reflect.DeepEqual(got, without) {
			t.Errorf("%s: the option changed the rules: %v", name, got)
		}
	}

	// Other conditions of the rule must not show up in the exemption.
	c := dnsConfig(func(r *config.Rule) {
		r.Domains, r.IPs, r.Ports = []string{"a.com"}, []string{"8.8.8.8"}, []string{"443"}
	})
	app := []string{config.AppRegex("tunnel.exe")}
	got, names := routeRules(c)
	if !reflect.DeepEqual(got[:4], []object{
		{"port": 53, "ip_is_private": true, "ip_cidr": []string{"172.19.88.2/32", "100.64.0.0/10"}, "action": "hijack-dns"},
		{"process_path_regex": app, "port": 53, "ip_version": 6, "action": "reject"},
		{"process_path_regex": app, "port": 53, "action": "route", "outbound": tagDirect},
		{"port": 53, "action": "hijack-dns"},
	}) || !slices.Equal(names[:4], []string{"DNS", "IPv6 off", "dns tunnel", "DNS"}) {
		t.Errorf("%v\n%v", names, got)
	}
	got, names = routeRules(dnsConfig(func(*config.Rule) {}))
	if !reflect.DeepEqual(got[3:], want) || !slices.Equal(names[3:], wantNames) {
		t.Errorf("the other rules changed: %v", got)
	}
	c.Settings.IPv6 = true
	if _, names = routeRules(c); !slices.Equal(names[:3], []string{"DNS", "dns tunnel", "DNS"}) {
		t.Error(names)
	}
}

// newGuard has the real rules of the engine, without a tunnel.
func newGuard(t *testing.T, c *config.Config) *directGuard {
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	built := compile(c, environment{hasIPv6: true})
	delete(built.options, "inbounds")
	data, _ := json.Marshal(built.options)
	ctx := registries(service.ContextWithDefaultRegistry(context.Background()))
	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	b, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	router := service.FromContext[adapter.Router](ctx)
	if got := len(router.Rules()); got != len(built.ruleNames) {
		t.Fatalf("%d rules, %d names", got, len(built.ruleNames))
	}
	return &directGuard{router: router, outbound: service.FromContext[adapter.OutboundManager](ctx), dns: service.FromContext[adapter.DNSRouter](ctx)}
}

func TestDirectDNSGuard(t *testing.T) {
	to := func(s string) M.Socksaddr { return M.SocksaddrFromNetIP(netip.MustParseAddrPort(s)) }
	flow := func(g *directGuard, app *string, lookups *int) *directPacketConn {
		g.owner = func(_, _ netip.AddrPort) *adapter.ConnectionOwner {
			*lookups++
			if *app == "" {
				return nil
			}
			return &adapter.ConnectionOwner{ProcessPath: *app}
		}
		m := adapter.InboundContext{Network: "udp", Source: to("172.19.88.1:5000"), Destination: to("8.8.8.8:53"), ProcessInfo: &adapter.ConnectionOwner{ProcessPath: tunnelApp}}
		direct, ok := g.outbound.Outbound(tagDirect)
		if !ok {
			t.Fatal("no direct outbound")
		}
		return g.RoutedPacketConnection(context.Background(), nil, m, nil, direct).(*directPacketConn)
	}
	g := newGuard(t, dnsConfig(func(*config.Rule) {}))

	app, lookups := tunnelApp, 0
	c := flow(g, &app, &lookups)
	for i := range 600 {
		if !c.check(M.SocksaddrFrom(netip.AddrFrom4([4]byte{9, 9, byte(i >> 8), byte(i)}), 53)) {
			t.Fatal("a resolver was refused", i)
		}
	}
	c.last = time.Now().Add(-time.Second)
	if !c.check(to("9.9.0.7:53")) {
		t.Error("refused after a pause")
	}

	for destination, want := range map[string]bool{
		"1.1.1.1:53": true, "172.19.88.2:53": false, "192.168.1.1:53": false, "10.0.0.1:53": false,
		"100.64.0.1:53": false, "[2001:4860:4860::8888]:53": false, "[fd00::1]:53": false,
	} {
		if got := flow(g, &app, &lookups).check(to(destination)); got != want {
			t.Errorf("%s: %v", destination, got)
		}
	}

	// The port now belongs to another app, or to nobody knows whom.
	for _, app := range []string{otherApp, ""} {
		if flow(g, &app, &lookups).check(to("1.1.1.1:53")) {
			t.Errorf("%q: a new resolver was allowed", app)
		}
		if flow(g, &app, &lookups).check(to("8.8.8.8:53")) {
			t.Errorf("%q: the engine's old owner was believed", app)
		}
		owner := tunnelApp
		c := flow(g, &owner, &lookups)
		if !c.check(to("8.8.8.8:53")) {
			t.Error("the first packet was refused")
		}
		owner = app
		if c.check(to("8.8.8.8:53")) {
			t.Errorf("%q: a resolver of the app before was allowed", app)
		}
	}

	app = tunnelApp
	if flow(newGuard(t, dnsConfig(func(r *config.Rule) { r.DirectDNS = false })), &app, &lookups).check(to("1.1.1.1:53")) {
		t.Error("allowed without the option")
	}
	all := dnsConfig(func(*config.Rule) {})
	all.Settings.IPv6 = true
	if !flow(newGuard(t, all), &app, &lookups).check(to("[2001:4860:4860::8888]:53")) {
		t.Error("IPv6 was refused although it is on")
	}
}

// Every direct DNS packet needs this lookup.
func BenchmarkOwner(b *testing.B) {
	for range 500 {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		defer c.Close()
	}
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	g, err := newDirectGuard(b.Context(), nil, nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	source := c.LocalAddr().(*net.UDPAddr).AddrPort()
	for b.Loop() {
		if g.owner(source, netip.MustParseAddrPort("8.8.8.8:53")) == nil {
			b.Fatal("the owner was not found")
		}
	}
}
