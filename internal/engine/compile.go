package engine

import (
	"net/netip"
	"runtime"
	"sort"
	"strings"

	"github.com/arashnm80/arash-vpn/internal/config"
	"go4.org/netipx"
)

type object = map[string]any

const (
	tagDirect   = "direct"
	tagLocalDNS = "dns-local"
)

func proxyTag(p config.Proxy) string { return "proxy-" + p.ID }
func dnsTag(p config.Proxy) string   { return "dns-" + p.ID }

// interfaceName is empty on macOS, which only knows names like utun4.
var interfaceName = map[bool]string{false: "arash-vpn"}[runtime.GOOS == "darwin"]

const (
	tunnelDNS  = "172.19.88.2" // answered inside the tunnel
	tunnelIPv4 = "172.19.88.1/30"
	carrierNAT = "100.64.0.0/10" // shared by an internet provider's customers
	tunnelIPv6 = "fdfe:dcba:9888::1/126"
)

// TunnelPrefixes are the address ranges of the tunnel adapter.
func TunnelPrefixes() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix(tunnelIPv4).Masked(), netip.MustParsePrefix(tunnelIPv6).Masked()}
}

// environment is what compile needs to know about this computer.
type environment struct {
	ownPaths []string // this program
	// bypassPaths are the local programs that provide the SOCKS proxies.
	// Tunnelling them would send a proxy's own traffic back into it.
	bypassPaths []string
	hasIPv6     bool
	ruleSetFile func(tag string) string
}

type compiled struct {
	options object
	// ruleNames[i] is the display name of route rule i.
	ruleNames []string
}

// ruleSets returns the geo lists the enabled rules need, for example
// "geoip-ir" and "geosite-netflix".
func ruleSets(c *config.Config) []string {
	seen := map[string]bool{}
	for _, r := range c.Rules {
		if !r.Enabled {
			continue
		}
		ip, site := ruleLists(r)
		for _, tag := range append(ip, site...) {
			seen[tag] = true
		}
	}
	tags := make([]string, 0, len(seen))
	for tag := range seen {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	return tags
}

func ruleLists(r config.Rule) (ip, site []string) {
	for _, cc := range r.Countries {
		ip = append(ip, "geoip-"+strings.ToLower(cc))
	}
	for _, s := range r.Domains {
		if d, err := config.ParseDomain(s); err == nil && d.Kind == config.DomainList {
			site = append(site, "geosite-"+d.Value)
		}
	}
	return ip, site
}

// UsedProxies returns the proxies that traffic can actually reach.
func UsedProxies(c *config.Config) []config.Proxy {
	used := map[string]bool{}
	mark := func(action, id string) {
		if p, ok := c.FindProxy(id); ok && action == config.ActionProxy {
			used[p.ID] = true
		}
	}
	for _, r := range c.Rules {
		if r.Enabled {
			mark(r.Action, r.ProxyID)
		}
	}
	mark(c.Default.Action, c.Default.ProxyID)
	var out []config.Proxy
	for _, p := range c.Proxies {
		if used[p.ID] {
			out = append(out, p)
		}
	}
	return out
}

func domainConditions(domains []string) object {
	o := object{}
	add := func(key, value string) {
		list, _ := o[key].([]string)
		o[key] = append(list, value)
	}
	for _, s := range domains {
		d, err := config.ParseDomain(s)
		if err != nil {
			continue
		}
		switch d.Kind {
		case config.DomainTree:
			add("domain", d.Value)
			add("domain_suffix", "."+d.Value)
		case config.DomainSub:
			add("domain_suffix", "."+d.Value)
		case config.DomainExact:
			add("domain", d.Value)
		case config.DomainPattern:
			add("domain_regex", d.Value)
		}
	}
	return o
}

func ipConditions(ips []string) []string {
	var out []string
	for _, s := range ips {
		first, last, err := config.ParseIPs(s)
		if err != nil {
			continue
		}
		for _, p := range netipx.IPRangeFrom(first, last).Prefixes() {
			out = append(out, p.String())
		}
	}
	return out
}

func appPaths(r config.Rule) (paths []string) {
	for _, a := range r.Apps {
		paths = append(paths, config.AppRegex(a))
	}
	return paths
}

// directDNS returns the rules that let some apps' DNS queries out directly.
// They belong before the rule that answers all other queries.
func directDNS(c *config.Config) (rules []object, names []string) {
	add := func(name string, r object) {
		if rules == nil {
			// Ordinary lookups go to the tunnel's own address or a home router.
			// Those are still answered here, also for these apps.
			rules = append(rules, object{"port": 53, "ip_is_private": true, "ip_cidr": []string{tunnelDNS + "/32", carrierNAT}, "action": "hijack-dns"})
			names = append(names, "DNS")
		}
		rules = append(rules, r)
		names = append(names, name)
	}
	for _, r := range c.Rules {
		if !r.Enabled || !r.DirectDNS || r.Action != config.ActionDirect || len(r.Apps) == 0 {
			continue
		}
		match := object{"process_path_regex": appPaths(r), "port": 53}
		if !c.Settings.IPv6 {
			add("IPv6 off", merge(match, object{"ip_version": 6, "action": "reject"}))
		}
		add(r.Name, merge(match, object{"action": "route", "outbound": tagDirect}))
	}
	return rules, names
}

// conditions splits a rule into matchers that are alternatives of each other.
// Lists get their own matcher because mixing a rule-set with inline addresses
// in one matcher does not reliably mean "either".
func conditions(r config.Rule) []object {
	base := object{}
	if len(r.Apps) > 0 {
		base["process_path_regex"] = appPaths(r)
	}
	var ports []int
	var portRanges []string
	for _, s := range r.Ports {
		from, to, err := config.ParsePorts(s)
		if err != nil {
			continue
		}
		if from == to {
			ports = append(ports, from)
		} else {
			portRanges = append(portRanges, strings.ReplaceAll(strings.ReplaceAll(s, " ", ""), "-", ":"))
		}
	}
	if ports != nil {
		base["port"] = ports
	}
	if portRanges != nil {
		base["port_range"] = portRanges
	}
	if r.Network != "" {
		base["network"] = r.Network
	}

	var out []object
	inline := domainConditions(r.Domains)
	if cidrs := ipConditions(r.IPs); cidrs != nil {
		inline["ip_cidr"] = cidrs
	}
	if len(inline) > 0 {
		out = append(out, merge(base, inline))
	}
	ip, site := ruleLists(r)
	if lists := append(ip, site...); len(lists) > 0 {
		out = append(out, merge(base, object{"rule_set": lists}))
	}
	if out == nil {
		out = []object{base}
	}
	return out
}

func merge(a, b object) object {
	o := make(object, len(a)+len(b))
	for k, v := range a {
		o[k] = v
	}
	for k, v := range b {
		o[k] = v
	}
	return o
}

func compile(c *config.Config, env environment) compiled {
	var (
		rules []object
		names []string
	)
	add := func(name string, r object) {
		rules = append(rules, r)
		names = append(names, name)
	}

	// send emits the rules that carry out an action for one matcher.
	send := func(name string, match object, action, proxyID string) {
		switch action {
		case config.ActionDirect:
			add(name, merge(match, object{"action": "route", "outbound": tagDirect}))
		case config.ActionBlock:
			add(name, merge(match, object{"action": "reject"}))
		case config.ActionProxy:
			p, ok := c.FindProxy(proxyID)
			if !ok {
				// Never fall back to an unprotected connection.
				add(name, merge(match, object{"action": "reject"}))
				return
			}
			network, _ := match["network"].(string)
			if network != "tcp" {
				udp := merge(match, object{"network": "udp"})
				switch p.UDP {
				case config.UDPBlock:
					add(name, merge(udp, object{"action": "reject"}))
				case config.UDPDirect:
					add(name, merge(udp, object{"action": "route", "outbound": tagDirect}))
				}
			}
			add(name, merge(match, object{"action": "route", "outbound": proxyTag(p)}))
		}
	}

	if len(env.ownPaths) > 0 {
		// TCP only. The sender of a UDP packet is found by its port, which this
		// program may have been given a moment after another app let go of it;
		// that app's packet would then leave outside the tunnel.
		add("Arash VPN", object{"process_path_regex": exactPaths(env.ownPaths), "network": "tcp", "action": "route", "outbound": tagDirect})
	}
	if len(env.bypassPaths) > 0 {
		add("Proxy program", object{"process_path_regex": exactPaths(env.bypassPaths), "action": "route", "outbound": tagDirect})
	}
	dnsRules, dnsNames := directDNS(c)
	rules, names = append(rules, dnsRules...), append(names, dnsNames...)
	add("DNS", object{"port": 53, "action": "hijack-dns"})
	if c.Settings.BypassLAN {
		add("Local network", object{"ip_is_private": true, "action": "route", "outbound": tagDirect})
		add("Local network", object{"ip_cidr": []string{"224.0.0.0/3", "ff00::/8"}, "action": "route", "outbound": tagDirect})
	}
	if !c.Settings.IPv6 {
		add("IPv6 off", object{"ip_version": 6, "action": "reject"})
	}

	// The engine forgets a UDP flow on these ports after 10 to 30 idle seconds.
	// Calls (WebRTC) and other long-lived sessions need their flow kept.
	add("", object{"network": "udp", "port": []int{443, 3478}, "action": "route-options", "udp_timeout": "3m"})

	needDomains := false
	for _, r := range c.Rules {
		if r.Enabled && len(r.Domains) > 0 {
			needDomains = true
		}
	}
	if needDomains {
		// Reads the host name from TLS, HTTP and QUIC. It is only switched on
		// when a rule needs it, as it holds each new connection for a moment.
		add("", object{"action": "sniff", "sniffer": []string{"tls", "http", "quic"}, "timeout": "100ms"})
	}
	for _, r := range c.Rules {
		if !r.Enabled {
			continue
		}
		for _, match := range conditions(r) {
			send(r.Name, match, r.Action, r.ProxyID)
		}
	}
	final := tagDirect
	switch c.Default.Action {
	case config.ActionBlock:
		send("Everything else", object{"network": []string{"tcp", "udp"}}, config.ActionBlock, "")
	case config.ActionProxy:
		if p, ok := c.FindProxy(c.Default.ProxyID); ok {
			final = proxyTag(p)
			if p.UDP == config.UDPBlock || p.UDP == config.UDPDirect {
				send("Everything else", object{}, config.ActionProxy, p.ID)
			}
		}
	}

	outbounds := []object{{"type": "direct", "tag": tagDirect}}
	for _, p := range c.Proxies {
		o := object{"type": "socks", "tag": proxyTag(p), "server": p.Host, "server_port": p.Port, "version": "5"}
		if p.Username != "" {
			o["username"], o["password"] = p.Username, p.Password
		}
		if p.UDP == config.UDPOverTC {
			o["udp_over_tcp"] = true
		}
		if _, err := netip.ParseAddr(p.Host); err != nil {
			o["domain_resolver"] = tagLocalDNS
		}
		outbounds = append(outbounds, o)
	}

	addresses := []string{tunnelIPv4}
	if env.hasIPv6 {
		// Captured even with IPv6 off, so that it is rejected and cannot leak.
		addresses = append(addresses, tunnelIPv6)
	}
	route := object{
		"rules":                   rules,
		"final":                   final,
		"auto_detect_interface":   true,
		"find_process":            true,
		"default_domain_resolver": tagLocalDNS,
	}
	var sets []object
	for _, tag := range ruleSets(c) {
		sets = append(sets, object{"type": "local", "tag": tag, "format": "binary", "path": env.ruleSetFile(tag)})
	}
	if sets != nil {
		route["rule_set"] = sets
	}
	return compiled{
		ruleNames: names,
		options: object{
			"log": object{"level": c.Settings.LogLevel, "disabled": false},
			"dns": compileDNS(c),
			"inbounds": []object{{
				"type":           "tun",
				"tag":            "tun",
				"interface_name": interfaceName,
				"address":        addresses,
				"auto_route":     true,
				"strict_route":   true,
			}},
			"outbounds": outbounds,
			"route":     route,
		},
	}
}

// compileDNS resolves names where the connection will go: through the proxy
// for proxied names, with the normal resolver for direct ones.
func compileDNS(c *config.Config) object {
	servers := []object{{"type": "local", "tag": tagLocalDNS}}
	d, _ := config.ParseDNS(c.Settings.RemoteDNS)
	for _, p := range UsedProxies(c) {
		s := object{"type": d.Type, "tag": dnsTag(p), "server": d.Host, "server_port": d.Port, "detour": proxyTag(p)}
		if d.Type == "udp" && p.UDP != config.UDPSocks && p.UDP != config.UDPOverTC {
			s["type"] = "tcp"
		}
		if d.Type == "https" && d.Path != "" {
			s["path"] = d.Path
		}
		if _, err := netip.ParseAddr(d.Host); err != nil {
			s["domain_resolver"] = tagLocalDNS
		}
		servers = append(servers, s)
	}
	serverFor := func(action, id string) string {
		if p, ok := c.FindProxy(id); ok && action == config.ActionProxy {
			return dnsTag(p)
		}
		return tagLocalDNS
	}
	// Answered here, without any server: see Engine.Alive.
	rules := []object{{"domain": probeName, "action": "predefined", "rcode": "NOERROR", "answer": []string{probeName + ". 1 IN A " + probeAnswer}}}
	for _, p := range c.Proxies {
		if m := domainConditions(p.ServerNames); len(m) > 0 {
			rules = append(rules, merge(m, object{"action": "route", "server": tagLocalDNS}))
		}
	}
	for _, r := range c.Rules {
		// Windows looks names up in one shared service, so the app behind a
		// query is unknown. App rules therefore cannot steer DNS.
		if !r.Enabled || len(r.Apps) > 0 || r.Action == config.ActionBlock {
			continue
		}
		server := serverFor(r.Action, r.ProxyID)
		if m := domainConditions(r.Domains); len(m) > 0 {
			rules = append(rules, merge(m, object{"action": "route", "server": server}))
		}
		if _, site := ruleLists(r); len(site) > 0 {
			rules = append(rules, object{"rule_set": site, "action": "route", "server": server})
		}
	}
	strategy := "ipv4_only"
	if c.Settings.IPv6 {
		strategy = "prefer_ipv4"
	}
	o := object{
		"servers":         servers,
		"final":           serverFor(c.Default.Action, c.Default.ProxyID),
		"strategy":        strategy,
		"reverse_mapping": true,
	}
	o["rules"] = rules
	return o
}
