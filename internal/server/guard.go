package server

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/arashnm80/arash-vpn/internal/config"
	"github.com/arashnm80/arash-vpn/internal/engine"
	"github.com/arashnm80/arash-vpn/internal/killswitch"
	"github.com/arashnm80/arash-vpn/internal/platform"
)

// guard keeps the system's traffic filters in line with the settings.
type guard struct {
	op       sync.Mutex // one change at a time
	resolver *killswitch.Resolver
	last     *blocking

	mu     sync.Mutex // guards the fields below
	active bool
	err    string
}

type blocking struct {
	killswitch.Options
	// Names are the hosts needed to reach the proxy server: "example.com" for
	// one name, ".example.com" for everything below it. Windows looks names
	// up in one shared service, so these cannot be allowed per program.
	// Instead, Windows sends exactly these lookups to a killswitch.Resolver.
	Names []string
}

type guardState struct {
	Supported bool   `json:"supported"`
	Active    bool   `json:"active"` // traffic outside the tunnel is blocked
	Error     string `json:"error,omitempty"`
}

func (g *guard) state() guardState {
	g.mu.Lock()
	defer g.mu.Unlock()
	return guardState{killswitch.Supported(), g.active, g.err}
}

func (g *guard) set(active bool, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active, g.err = active, ""
	if err != nil {
		g.err = err.Error()
	}
}

func programsPath(dir string) string { return filepath.Join(dir, "proxy-programs.json") }

// startGuard renews the filters: this program may have moved. Filters that are
// there although the setting is off stay until the user decides, because
// removing them could expose traffic.
func (s *Server) startGuard() {
	if s.cfg.Settings.KillSwitch {
		if err := s.block(s.cfg); err != nil {
			s.Engine.Logs.Add("error", "Blocking traffic outside the tunnel: "+err.Error())
		}
		return
	}
	s.guard.set(killswitch.Active(), nil)
}

// block turns the filters on, or brings them up to date.
func (s *Server) block(c *config.Config) error {
	g := &s.guard
	g.op.Lock()
	defer g.op.Unlock()
	was := g.state().Active || killswitch.Active()
	o := blocking{
		Options: killswitch.Options{
			Apps:   append(engine.OwnPaths(), s.proxyPrograms(c)...),
			Tunnel: engine.TunnelPrefixes(),
			LAN:    c.Settings.BypassLAN,
		},
		Names: proxyNames(c),
	}
	if g.last != nil && reflect.DeepEqual(*g.last, o) {
		return nil
	}
	err := s.startResolver(o)
	if err == nil {
		err = killswitch.Enable(o.Options)
	}
	if err == nil {
		err = s.setNames(o.Names)
	}
	if err != nil {
		g.last = nil
		if !was { // do not leave half of it behind
			err = errors.Join(err, killswitch.Disable())
			s.stopResolver()
		}
		g.set(killswitch.Active(), err)
		return err
	}
	g.last = &o
	g.set(true, nil)
	// Works without this program, in case it is broken or deleted.
	os.WriteFile(filepath.Join(s.dir, "unblock.ps1"), killswitch.RecoveryScript, 0o600)
	return nil
}

// setNames sends lookups of the proxy server's names to the resolver, unless
// the tunnel is up: it answers them itself, and keeps apps from any other DNS
// server, this program's resolver included.
func (s *Server) setNames(names []string) error {
	if s.Engine.State().Status == engine.StatusOn {
		names = nil
	}
	return killswitch.SetNames(names)
}

// tunnelChanged has to be called after the tunnel went up or down.
func (s *Server) tunnelChanged() {
	g := &s.guard
	g.op.Lock()
	defer g.op.Unlock()
	if g.last == nil {
		return
	}
	if err := s.setNames(g.last.Names); err != nil {
		s.Engine.Logs.Add("error", err.Error())
	}
}

// unblock lets traffic through again.
func (s *Server) unblock() error {
	g := &s.guard
	g.op.Lock()
	defer g.op.Unlock()
	g.last = nil
	err := killswitch.Disable()
	g.set(killswitch.Active(), err)
	s.stopResolver()
	return err
}

func (s *Server) startResolver(o blocking) error {
	g := &s.guard
	if len(o.Names) == 0 {
		s.stopResolver()
		return nil
	}
	if g.resolver == nil {
		var err error
		for range 10 { // after an update the old version may still be closing
			if g.resolver, err = killswitch.StartResolver(o.Tunnel); err == nil {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		if err != nil {
			g.resolver = nil
			return errors.Join(errors.New("can't look up the proxy server's name"), err)
		}
	}
	g.resolver.SetNames(o.Names)
	return nil
}

func (s *Server) stopResolver() {
	if s.guard.resolver != nil {
		s.guard.resolver.Close()
		s.guard.resolver = nil
	}
}

// proxyNames are the hosts that must be found before the tunnel can work.
func proxyNames(c *config.Config) []string {
	var out []string
	add := func(names ...string) {
		for _, n := range names {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	for _, p := range c.Proxies {
		if _, err := netip.ParseAddr(p.Host); err != nil && p.Host != "localhost" {
			add(p.Host)
		}
		for _, name := range p.ServerNames {
			d, err := config.ParseDomain(name)
			if err != nil {
				continue
			}
			switch d.Kind {
			case config.DomainExact:
				add(d.Value)
			case config.DomainSub:
				add("." + d.Value)
			case config.DomainTree:
				add(d.Value, "."+d.Value)
			}
		}
	}
	return out
}

// proxyPrograms returns the local programs that provide the proxies in use. A
// program that is not running yet is remembered from the last time: it has to
// reach its server before there is a tunnel.
func (s *Server) proxyPrograms(c *config.Config) []string {
	known := map[string]string{}
	data, _ := os.ReadFile(programsPath(s.dir))
	json.Unmarshal(data, &known)
	current := map[string]string{}
	var out []string
	for _, p := range engine.UsedProxies(c) {
		if !onThisPC(p.Host) {
			continue
		}
		path, err := platform.ListenerPath(p.Port)
		if err != nil {
			path = known[p.Address()]
		}
		if path != "" {
			current[p.Address()] = path
			out = append(out, engine.WithCores(path)...)
		}
	}
	if !reflect.DeepEqual(known, current) {
		data, _ = json.Marshal(current)
		config.WriteFile(programsPath(s.dir), data)
	}
	return out
}

func onThisPC(host string) bool {
	ip := net.ParseIP(host)
	if host == "localhost" || ip.IsLoopback() {
		return true
	}
	addrs, _ := net.InterfaceAddrs()
	return slices.ContainsFunc(addrs, func(a net.Addr) bool {
		n, ok := a.(*net.IPNet)
		return ok && ip != nil && n.IP.Equal(ip)
	})
}

// AllowTraffic turns the setting off and removes the filters.
func (s *Server) AllowTraffic() error {
	s.change.Lock()
	defer s.change.Unlock()
	s.mu.Lock()
	c := *s.cfg
	s.mu.Unlock()
	c.Settings.KillSwitch = false
	return s.setConfig(&c)
}

// setConfig saves and uses a valid config. The caller holds s.change.
func (s *Server) setConfig(c *config.Config) error {
	if c.Settings.KillSwitch {
		// First, so that the setting is only ever shown on when it works.
		if err := s.block(c); err != nil {
			return err
		}
	}
	if err := c.Save(s.configPath()); err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg = c
	s.mu.Unlock()
	s.Engine.Stats.Enable(c.Settings.Statistics)
	s.runShares(c)
	if !c.Settings.KillSwitch && s.guard.state().Active {
		return s.unblock()
	}
	return nil
}

// Unblock is the way out when the app does not work: it removes the filters
// directly, then turns the setting off so that they do not come back.
func Unblock(dir string) error {
	err := killswitch.Disable()
	if c, _, loadErr := config.Load(filepath.Join(dir, "config.json")); loadErr == nil && c.Settings.KillSwitch {
		c.Settings.KillSwitch = false
		err = errors.Join(err, c.Save(filepath.Join(dir, "config.json")))
	}
	if running, ok := connectTo(dir, "POST", "/api/unblock"); ok {
		running.Body.Close()
	}
	return err
}
