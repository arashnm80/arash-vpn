// Package config holds the user-facing settings: proxies, rules and options.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

const (
	ActionProxy  = "proxy"
	ActionDirect = "direct"
	ActionBlock  = "block"

	UDPSocks  = "socks5" // SOCKS5 UDP ASSOCIATE
	UDPOverTC = "uot"    // sing-box UDP-over-TCP extension
	UDPBlock  = "block"
	UDPDirect = "direct"
)

type Proxy struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	UDP      string `json:"udp"`
	// ServerNames are the hosts the local proxy program itself connects to.
	// They are looked up outside the tunnel: otherwise finding the server
	// would need the proxy, and the proxy would need the server.
	ServerNames []string `json:"serverNames,omitempty"`
}

func (p Proxy) Address() string { return net.JoinHostPort(p.Host, strconv.Itoa(p.Port)) }

// Rule matches when every filled-in condition matches. Domains, IPs and
// Countries together form one condition (the destination): any of them is enough.
type Rule struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Enabled   bool     `json:"enabled"`
	Apps      []string `json:"apps,omitempty"`
	Domains   []string `json:"domains,omitempty"`
	IPs       []string `json:"ips,omitempty"`
	Countries []string `json:"countries,omitempty"`
	Ports     []string `json:"ports,omitempty"`
	Network   string   `json:"network,omitempty"` // "", "tcp" or "udp"
	Action    string   `json:"action"`
	ProxyID   string   `json:"proxyId,omitempty"` // empty: the first proxy
	// DirectDNS lets the DNS queries of these apps out directly, whatever else
	// the rule asks for. Only for a direct rule with apps.
	DirectDNS bool `json:"directDns,omitempty"`
}

// Share offers one of this computer's internet connections as a proxy on a
// server, over SSH.
type Share struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Server  string `json:"server"` // as for the ssh command: a name from ~/.ssh/config, user@host, or ssh://user@host:port
	Port    int    `json:"port"`   // on the server, on 127.0.0.1
	Exit    string `json:"exit"`   // "direct" or "proxy"
	ProxyID string `json:"proxyId,omitempty"`
}

type Target struct {
	Action  string `json:"action"`
	ProxyID string `json:"proxyId,omitempty"`
}

type Settings struct {
	BypassLAN   bool   `json:"bypassLan"`
	IPv6        bool   `json:"ipv6"`
	RemoteDNS   string `json:"remoteDns"`
	AutoConnect bool   `json:"autoConnect"`
	LogLevel    string `json:"logLevel"`
	CheckUpdate bool   `json:"checkUpdate"`
	// KillSwitch blocks traffic that is not in the tunnel, also when the app is closed.
	KillSwitch bool `json:"killSwitch"`
	// Statistics keeps daily totals per app, site, rule and route.
	Statistics bool `json:"statistics"`
	// DirectPort is a proxy on this computer that always goes direct; 0 is off.
	DirectPort  int    `json:"directPort,omitempty"`
	UpdateToken string `json:"updateToken,omitempty"` // GitHub token, for a private repository
}

type Config struct {
	Proxies  []Proxy  `json:"proxies"`
	Rules    []Rule   `json:"rules"`
	Default  Target   `json:"default"`
	Shares   []Share  `json:"shares"`
	Settings Settings `json:"settings"`
}

func Default() *Config {
	return &Config{
		Proxies: []Proxy{},
		Rules:   []Rule{},
		Shares:  []Share{},
		Default: Target{Action: ActionProxy},
		Settings: Settings{
			BypassLAN:  true,
			RemoteDNS:  "https://1.1.1.1/dns-query",
			LogLevel:   "warn",
			Statistics: true, CheckUpdate: true,
		},
	}
}

// Dir is the folder with the config file and downloaded country data.
func Dir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "ArashVPN"), nil
}

// If the file is damaged, for example by a power cut, the copy that Save kept
// is used, and damaged tells what was wrong.
func Load(path string) (c *Config, damaged error, err error) {
	c, err = load(path)
	if err == nil {
		if _, statErr := os.Stat(path + ".bak"); errors.Is(statErr, os.ErrNotExist) {
			if data, readErr := os.ReadFile(path); readErr == nil {
				WriteFile(path+".bak", data)
			}
		}
		return c, nil, nil
	}
	if _, statErr := os.Stat(path + ".bak"); statErr == nil {
		if old, oldErr := load(path + ".bak"); oldErr == nil {
			return old, err, nil
		}
	}
	return nil, nil, err
}

func load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return nil, err
	}
	c := Default()
	if err := json.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("%s is not valid: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s is not valid: %w", path, err)
	}
	return c, nil
}

// Save writes through a temporary file so a crash cannot leave half a config.
func (c *Config) Save(path string) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := WriteFile(path, data); err != nil {
		return err
	}
	return WriteFile(path+".bak", data)
}

// WriteFile replaces a file such that a crash or a power cut leaves either
// the old or the new contents.
func WriteFile(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync() // or the name could reach the disk before the contents
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// FindProxy resolves a proxy ID; an empty ID means the first proxy.
func (c *Config) FindProxy(id string) (Proxy, bool) {
	for _, p := range c.Proxies {
		if id == "" || p.ID == id {
			return p, true
		}
	}
	return Proxy{}, false
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Validate checks the config and tidies user input in place.
func (c *Config) Validate() error {
	if c.Proxies == nil {
		c.Proxies = []Proxy{}
	}
	if c.Rules == nil {
		c.Rules = []Rule{}
	}
	seen := map[string]bool{}
	for i := range c.Proxies {
		p := &c.Proxies[i]
		p.Host = strings.Trim(strings.TrimSpace(p.Host), "[]")
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" {
			p.Name = p.Address()
		}
		if !idPattern.MatchString(p.ID) || seen[p.ID] {
			return fmt.Errorf("proxy %q has a missing or repeated id", p.Name)
		}
		seen[p.ID] = true
		if err := p.Validate(); err != nil {
			return err
		}
	}
	for i := range c.Rules {
		r := &c.Rules[i]
		if !idPattern.MatchString(r.ID) {
			return fmt.Errorf("rule %d has no valid id", i+1)
		}
		if err := c.validateRule(r, i); err != nil {
			return err
		}
	}
	if err := c.checkTarget(c.Default.Action, c.Default.ProxyID); err != nil {
		return fmt.Errorf("everything else: %w", err)
	}
	if err := c.validateShares(); err != nil {
		return err
	}
	switch c.Settings.LogLevel {
	case "error", "warn", "info", "debug":
	case "":
		c.Settings.LogLevel = "warn"
	default:
		return fmt.Errorf("unknown log level %q", c.Settings.LogLevel)
	}
	c.Settings.UpdateToken = strings.TrimSpace(c.Settings.UpdateToken)
	_, err := ParseDNS(c.Settings.RemoteDNS)
	return err
}

// serverPattern keeps options and shell characters away from the ssh command.
var serverPattern = regexp.MustCompile(`^(ssh://)?[A-Za-z0-9_][A-Za-z0-9_.@:-]*$`)

func (c *Config) validateShares() error {
	if c.Shares == nil {
		c.Shares = []Share{}
	}
	if p := c.Settings.DirectPort; p != 0 && (p < 1024 || p > 65535) {
		return errors.New("the direct proxy needs a port between 1024 and 65535")
	}
	for _, p := range c.Proxies {
		if c.Settings.DirectPort == p.Port && (p.Host == "127.0.0.1" || p.Host == "localhost") {
			return fmt.Errorf("port %d on this computer already belongs to the proxy %q", p.Port, p.Name)
		}
	}
	ids, ports := map[string]bool{"local": true}, map[string]string{}
	for i := range c.Shares {
		s := &c.Shares[i]
		s.Server, s.Name = strings.TrimSpace(s.Server), strings.TrimSpace(s.Name)
		if s.Name == "" {
			s.Name = s.Server
		}
		if !idPattern.MatchString(s.ID) || ids[s.ID] {
			return fmt.Errorf("share %q has a missing or repeated id", s.Name)
		}
		ids[s.ID] = true
		if !serverPattern.MatchString(s.Server) {
			return fmt.Errorf("share %q needs a server: a name from your SSH settings, or user@host", s.Name)
		}
		if s.Port < 1024 || s.Port > 65535 {
			return fmt.Errorf("share %q needs a port between 1024 and 65535", s.Name)
		}
		place := fmt.Sprint(s.Server, " ", s.Port)
		if other := ports[place]; other != "" {
			return fmt.Errorf("shares %q and %q use the same port on the same server", other, s.Name)
		}
		ports[place] = s.Name
		switch s.Exit {
		case ActionDirect:
			s.ProxyID = ""
		case ActionProxy:
			if err := c.checkTarget(s.Exit, s.ProxyID); err != nil {
				return fmt.Errorf("share %q: %w", s.Name, err)
			}
			if _, ok := c.FindProxy(s.ProxyID); !ok {
				return fmt.Errorf("share %q needs a proxy; add one first", s.Name)
			}
		default:
			return fmt.Errorf("share %q has an unknown exit %q", s.Name, s.Exit)
		}
	}
	return nil
}

func (p *Proxy) Validate() error {
	if p.Host == "" || strings.ContainsAny(p.Host, " /\\@") {
		return fmt.Errorf("proxy %q needs a host name or IP address", p.Name)
	}
	if p.Port < 1 || p.Port > 65535 {
		return fmt.Errorf("proxy %q needs a port between 1 and 65535", p.Name)
	}
	if len(p.Username) > 255 || len(p.Password) > 255 {
		return fmt.Errorf("proxy %q: SOCKS5 allows at most 255 bytes for the username and password", p.Name)
	}
	p.ServerNames = clean(p.ServerNames)
	names := p.ServerNames[:0]
	for _, s := range p.ServerNames {
		if _, err := netip.ParseAddr(s); err == nil {
			continue // an address needs no lookup
		}
		if d, err := ParseDomain(s); err != nil || d.Kind == DomainList {
			return fmt.Errorf("proxy %q: %q is not a valid server name", p.Name, s)
		}
		names = append(names, s)
	}
	p.ServerNames = names
	switch p.UDP {
	case "":
		p.UDP = UDPSocks
	case UDPSocks, UDPOverTC, UDPBlock, UDPDirect:
	default:
		return fmt.Errorf("proxy %q has unknown UDP mode %q", p.Name, p.UDP)
	}
	return nil
}

func (c *Config) checkTarget(action, proxyID string) error {
	switch action {
	case ActionDirect, ActionBlock:
		return nil
	case ActionProxy:
		if proxyID != "" {
			if _, ok := c.FindProxy(proxyID); !ok {
				return errors.New("the chosen proxy no longer exists")
			}
		}
		return nil
	}
	return fmt.Errorf("unknown action %q", action)
}

func (c *Config) validateRule(r *Rule, i int) error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		r.Name = fmt.Sprintf("Rule %d", i+1)
	}
	fail := func(err error) error { return fmt.Errorf("rule %q: %w", r.Name, err) }
	r.Apps, r.Domains = clean(r.Apps), clean(r.Domains)
	r.IPs, r.Countries, r.Ports = clean(r.IPs), clean(r.Countries), clean(r.Ports)
	if len(r.Apps)+len(r.Domains)+len(r.IPs)+len(r.Countries)+len(r.Ports) == 0 && r.Network == "" {
		return fail(errors.New("add at least one app, domain, IP, country, port or protocol"))
	}
	for _, d := range r.Domains {
		if _, err := ParseDomain(d); err != nil {
			return fail(err)
		}
	}
	for _, ip := range r.IPs {
		if _, _, err := ParseIPs(ip); err != nil {
			return fail(err)
		}
	}
	for j, cc := range r.Countries {
		cc = strings.ToUpper(cc)
		if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
			return fail(fmt.Errorf("%q is not a two-letter country code", cc))
		}
		r.Countries[j] = cc
	}
	for _, p := range r.Ports {
		if _, _, err := ParsePorts(p); err != nil {
			return fail(err)
		}
	}
	if r.Network != "" && r.Network != "tcp" && r.Network != "udp" {
		return fail(fmt.Errorf("unknown protocol %q", r.Network))
	}
	if err := c.checkTarget(r.Action, r.ProxyID); err != nil {
		return fail(err)
	}
	if r.Action != ActionDirect || len(r.Apps) == 0 {
		r.DirectDNS = false // it would mean every app's DNS, or nothing
	}
	return nil
}

func clean(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

type DomainKind int

const (
	DomainTree    DomainKind = iota // the domain and all its subdomains
	DomainSub                       // subdomains only
	DomainExact                     // exactly this name
	DomainPattern                   // wildcard; Value is a regular expression
	DomainList                      // a geosite list
)

type Domain struct {
	Kind  DomainKind
	Value string
}

var (
	geositePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9!@_-]*$`)
	domainPattern  = regexp.MustCompile(`^[a-z0-9_*?]([a-z0-9_*?.-]*[a-z0-9_*?])?$`)
)

// ParseDomain understands "example.com", "*.example.com", "=example.com",
// wildcards such as "*ads*", and "geosite:netflix".
func ParseDomain(s string) (Domain, error) {
	bad := fmt.Errorf("%q is not a valid domain", s)
	v := strings.ToLower(strings.TrimSpace(s))
	if list, ok := strings.CutPrefix(v, "geosite:"); ok {
		if !geositePattern.MatchString(list) {
			return Domain{}, fmt.Errorf("%q is not a valid geosite list name", s)
		}
		return Domain{DomainList, list}, nil
	}
	if i := strings.Index(v, "://"); i >= 0 { // a pasted URL
		v, _, _ = strings.Cut(v[i+3:], "/")
		v, _, _ = strings.Cut(v, ":")
	}
	exact := strings.HasPrefix(v, "=")
	v = strings.TrimSuffix(strings.TrimPrefix(v, "="), ".")
	wild := strings.ContainsAny(v, "*?")
	if !wild {
		ascii, err := idna.Lookup.ToASCII(v)
		if err == nil {
			v = ascii
		}
	}
	if !domainPattern.MatchString(v) || (exact && wild) {
		return Domain{}, bad
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return Domain{}, fmt.Errorf("%q is an IP address; put it under IP addresses", s)
	}
	if exact {
		return Domain{DomainExact, v}, nil
	}
	if rest, ok := strings.CutPrefix(v, "*."); ok && rest != "" && !strings.ContainsAny(rest, "*?") {
		return Domain{DomainSub, rest}, nil
	}
	if wild {
		return Domain{DomainPattern, "^" + wildcard(v) + "$"}, nil
	}
	return Domain{DomainTree, v}, nil
}

func wildcard(s string) string {
	s = regexp.QuoteMeta(s)
	s = strings.ReplaceAll(s, `\*`, `.*`)
	return strings.ReplaceAll(s, `\?`, `.`)
}

// ParseIPs accepts "1.2.3.4", "10.0.0.0/8" and "10.0.0.1-10.0.0.9". For a
// single address or prefix, first and last are its bounds.
func ParseIPs(s string) (first, last netip.Addr, err error) {
	bad := fmt.Errorf("%q is not a valid IP address, CIDR block or range", s)
	if a, b, ok := strings.Cut(s, "-"); ok {
		first, e1 := netip.ParseAddr(strings.TrimSpace(a))
		last, e2 := netip.ParseAddr(strings.TrimSpace(b))
		if e1 != nil || e2 != nil || first.Is4() != last.Is4() || last.Less(first) || first.Zone()+last.Zone() != "" {
			return first, last, bad
		}
		return first, last, nil
	}
	if strings.Contains(s, "/") {
		p, e := netip.ParsePrefix(s)
		if e != nil {
			return first, last, bad
		}
		p = p.Masked()
		raw := p.Addr().AsSlice()
		for bit := p.Bits(); bit < len(raw)*8; bit++ {
			raw[bit/8] |= 1 << (7 - bit%8)
		}
		last, _ = netip.AddrFromSlice(raw)
		return p.Addr(), last, nil
	}
	a, e := netip.ParseAddr(s)
	if e != nil || a.Zone() != "" {
		return first, last, bad
	}
	return a, a, nil
}

// ParsePorts accepts "443" and "8000-9000".
func ParsePorts(s string) (from, to int, err error) {
	bad := fmt.Errorf("%q is not a valid port or port range", s)
	a, b, isRange := strings.Cut(s, "-")
	if !isRange {
		b = a
	}
	from, e1 := strconv.Atoi(strings.TrimSpace(a))
	to, e2 := strconv.Atoi(strings.TrimSpace(b))
	if e1 != nil || e2 != nil || from < 1 || to > 65535 || from > to {
		return 0, 0, bad
	}
	return from, to, nil
}

// AppRegex turns an app entry into a case-insensitive expression for the full
// executable path. Entries are a file name ("chrome.exe"), a full path, or a
// folder ("C:\Games\"); * and ? are wildcards.
func AppRegex(s string) string {
	s = strings.Trim(strings.TrimSpace(s), `"`)
	s = strings.ReplaceAll(s, "/", `\`)
	hasPath := strings.Contains(s, `\`)
	if strings.HasSuffix(s, `\`) {
		s += "*"
	}
	expr := strings.ReplaceAll(wildcard(s), `\\`, `[\\/]`)
	if hasPath {
		return `(?i)^` + expr + `$`
	}
	if !strings.Contains(s, ".") {
		expr += `(\.exe)?`
	}
	return `(?i)(^|[\\/])` + expr + `$`
}

type DNS struct {
	Type string // https, tls, tcp or udp
	Host string
	Port int
	Path string
}

// ParseDNS accepts https://1.1.1.1/dns-query, tls://, tcp://, udp:// or a bare address.
func ParseDNS(s string) (DNS, error) {
	bad := fmt.Errorf("%q is not a valid DNS server; try https://1.1.1.1/dns-query or tcp://8.8.8.8", s)
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		if a, err := netip.ParseAddr(s); err == nil && a.Is6() {
			s = "[" + s + "]"
		}
		s = "tcp://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return DNS{}, bad
	}
	ports := map[string]int{"https": 443, "tls": 853, "tcp": 53, "udp": 53}
	d := DNS{Type: u.Scheme, Host: u.Hostname(), Port: ports[u.Scheme], Path: u.Path}
	if d.Port == 0 {
		return DNS{}, bad
	}
	if u.Port() != "" {
		d.Port, err = strconv.Atoi(u.Port())
		if err != nil || d.Port < 1 || d.Port > 65535 {
			return DNS{}, bad
		}
	}
	return d, nil
}

// URL is the proxy in the form net/http understands. Names are resolved by the proxy.
func (p Proxy) URL() *url.URL {
	u := &url.URL{Scheme: "socks5h", Host: p.Address()}
	if p.Username != "" {
		u.User = url.UserPassword(p.Username, p.Password)
	}
	return u
}
