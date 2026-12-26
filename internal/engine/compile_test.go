package engine

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/arashnm80/arash-vpn/internal/config"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

func testConfig() *config.Config {
	c := config.Default()
	c.Proxies = []config.Proxy{
		{ID: "a", Name: "A", Host: "127.0.0.1", Port: 10808, ServerNames: []string{"my.server.net", "9.9.9.9"}},
		{ID: "b", Name: "B", Host: "proxy.example", Port: 1080, UDP: config.UDPBlock, Username: "u", Password: "p"},
	}
	c.Rules = []config.Rule{
		{ID: "1", Name: "apps", Enabled: true, Apps: []string{"firefox.exe"}, Ports: []string{"443", "19302-19309"}, Action: "proxy"},
		{ID: "2", Name: "iran", Enabled: true, Countries: []string{"ir"}, Domains: []string{"geosite:category-ir", "shad.ir"}, Action: "direct"},
		{ID: "3", Name: "b", Enabled: true, IPs: []string{"1.1.1.1-1.1.1.2"}, Action: "proxy", ProxyID: "b"},
		{ID: "4", Name: "off", Countries: []string{"us"}, Action: "block"},
	}
	return c
}

func TestCompile(t *testing.T) {
	c := testConfig()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got, want := ruleSets(c), []string{"geoip-ir", "geosite-category-ir"}; !reflect.DeepEqual(got, want) {
		t.Errorf("lists: %v", got)
	}
	out := compile(c, environment{bypassPaths: []string{`C:\pattn\xray.exe`}, hasIPv6: true, ruleSetFile: func(s string) string { return s }})
	data, err := json.Marshal(out.options)
	if err != nil {
		t.Fatal(err)
	}
	ctx := registries(service.ContextWithDefaultRegistry(context.Background()))
	o, err := singjson.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		t.Fatalf("the engine rejects the options: %v\n%s", err, data)
	}
	if len(o.Route.Rules) != len(out.ruleNames) {
		t.Error("rule names are out of step with rules")
	}

	rules := out.options["route"].(object)["rules"].([]object)
	var names []string
	for i, r := range rules {
		names = append(names, out.ruleNames[i]+"/"+r["action"].(string))
	}
	want := []string{
		"Proxy program/route", "DNS/hijack-dns", "Local network/route", "Local network/route", "IPv6 off/reject",
		"/route-options", "/sniff",
		"apps/route", "iran/route", "iran/route", // inline and list conditions are separate alternatives
		"b/reject", "b/route", // UDP is blocked before the rest is proxied
	}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("rules:\n got %v\nwant %v", names, want)
	}
	dnsRules := out.options["dns"].(object)["rules"].([]object)
	if first := dnsRules[1]; first["server"] != tagLocalDNS || !reflect.DeepEqual(first["domain"], []string{"my.server.net"}) {
		t.Errorf("the proxy's own server must be looked up directly first: %v", first)
	}
}

func TestNoSniffingWithoutDomainRules(t *testing.T) {
	c := testConfig()
	c.Rules = c.Rules[:1]
	for _, r := range compile(c, environment{}).options["route"].(object)["rules"].([]object) {
		if r["action"] == "sniff" {
			t.Error("sniffing costs time and no rule needs it")
		}
	}
}

func TestMissingProxyNeverGoesDirect(t *testing.T) {
	c := testConfig()
	c.Proxies = nil
	c.Default.Action = config.ActionDirect
	out := compile(c, environment{ruleSetFile: func(s string) string { return s }})
	for i, r := range out.options["route"].(object)["rules"].([]object) {
		if out.ruleNames[i] == "apps" && r["action"] != "reject" {
			t.Errorf("got %v", r)
		}
	}
}

func TestLogBufferWraps(t *testing.T) {
	b := newLogBuffer(3)
	for range 5 {
		b.Add("info", "x")
	}
	if got := b.Since(0); len(got) != 3 || got[0].Seq != 2 {
		t.Errorf("%+v", got)
	}
}
