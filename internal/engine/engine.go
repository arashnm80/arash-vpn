// Package engine turns the user's config into a running tunnel.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arashnm80/arash-vpn/internal/config"
	"github.com/arashnm80/arash-vpn/internal/platform"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxservice "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/tun"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/gofrs/uuid/v5"
)

const (
	StatusOff        = "off"
	StatusConnecting = "connecting"
	StatusOn         = "on"
)

type State struct {
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
	Since       int64  `json:"since,omitempty"` // Unix milliseconds
	Upload      int64  `json:"upload"`
	Download    int64  `json:"download"`
	Connections int    `json:"connections"`
}

type Connection struct {
	ID       string `json:"id"`
	App      string `json:"app"`
	Network  string `json:"network"`
	Host     string `json:"host,omitempty"`
	Dest     string `json:"dest"`
	Rule     string `json:"rule"`
	Action   string `json:"action"`
	Via      string `json:"via"`
	Upload   int64  `json:"upload"`
	Download int64  `json:"download"`
	Start    int64  `json:"start"`
	Closed   bool   `json:"closed"`
}

type session struct {
	box        *box.Box
	cancel     context.CancelFunc
	traffic    *trafficcontrol.Manager
	rules      map[adapter.Rule]string
	proxyNames map[string]string
	started    time.Time
	meter      meter
	programs   []string // that provide the proxies
}

type Engine struct {
	geo  *geoStore
	Logs *LogBuffer
	// Stuck is called when a tunnel does not close. Only a new process helps then.
	Stuck func()
	Stats *Stats

	op sync.Mutex // serialises Start and Stop

	mu         sync.Mutex // guards the fields below
	current    *session
	connecting bool
	cancel     context.CancelFunc
	lastError  string
}

func New(dir string) *Engine {
	return &Engine{geo: &geoStore{dir: filepath.Join(dir, "geo")}, Logs: newLogBuffer(1000), Stats: newStats(filepath.Join(dir, "statistics"))}
}

// registries lists the only engine parts this app uses. Everything else stays
// out of the executable.
func registries(ctx context.Context) context.Context {
	in := inbound.NewRegistry()
	tun.RegisterInbound(in)
	out := outbound.NewRegistry()
	direct.RegisterOutbound(out)
	socks.RegisterOutbound(out)
	d := dns.NewTransportRegistry()
	transport.RegisterTCP(d)
	transport.RegisterUDP(d)
	transport.RegisterTLS(d)
	transport.RegisterHTTPS(d)
	local.RegisterTransport(d)
	return box.Context(ctx, in, out, endpoint.NewRegistry(), d, boxservice.NewRegistry(), certificate.NewRegistry())
}

// Start connects, replacing a running tunnel if there is one.
func (e *Engine) Start(c *config.Config) error {
	e.op.Lock()
	defer e.op.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	e.mu.Lock()
	e.connecting, e.cancel, e.lastError = true, cancel, ""
	e.mu.Unlock()

	s, err := e.open(ctx, cancel, c)

	e.mu.Lock()
	e.connecting, e.cancel = false, nil
	if err != nil {
		if ctx.Err() != nil {
			err = errors.New("connecting was cancelled")
		} else {
			e.lastError = err.Error()
		}
		cancel()
	} else {
		e.current = s
	}
	e.mu.Unlock()
	debug.FreeOSMemory() // startup parses lists and options; give that back
	return err
}

func (e *Engine) open(ctx context.Context, cancel context.CancelFunc, c *config.Config) (*session, error) {
	used := UsedProxies(c)
	if len(used) == 0 && (c.Default.Action == config.ActionProxy || len(c.Proxies) == 0) {
		return nil, errors.New("add a SOCKS5 proxy first")
	}
	env, err := e.inspect(ctx, used)
	if err != nil {
		return nil, err
	}
	if err := e.geo.ensure(ctx, ruleSets(c), used, e.Logs); err != nil {
		return nil, err
	}
	if level, err := log.ParseLevel(c.Settings.LogLevel); err == nil {
		e.Logs.level.Store(int32(level))
	}
	built := compile(c, env)
	data, err := json.Marshal(built.options)
	if err != nil {
		return nil, err
	}
	ctx = registries(service.ContextWithDefaultRegistry(ctx))
	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		return nil, fmt.Errorf("prepare the tunnel: %w", err)
	}
	b, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return nil, fmt.Errorf("prepare the tunnel: %w", err)
	}
	// Attached by hand: asking box.New for it would also switch on parts this
	// app has no use for, such as a cache database.
	service.FromContext[log.Factory](ctx).AttachPlatformWriter(e.Logs)
	router := service.FromContext[adapter.Router](ctx)
	guard, err := newDirectGuard(ctx, router, service.FromContext[adapter.OutboundManager](ctx), service.FromContext[adapter.DNSRouter](ctx))
	if err != nil {
		b.Close()
		return nil, fmt.Errorf("prepare the tunnel: %w", err)
	}
	router.AppendTracker(guard)
	traffic := trafficcontrol.NewManager()
	router.AppendTracker(traffic)
	// The new setup is known to be valid, so the old tunnel can go now.
	e.closeCurrent()
	if ctx.Err() != nil {
		b.Close()
		return nil, ctx.Err()
	}
	if err := b.Start(); err != nil {
		b.Close()
		return nil, fmt.Errorf("start the tunnel: %w", err)
	}
	if err := platform.SetDNS(tunnelDNS); err != nil {
		platform.SetDNS("")
		b.Close()
		return nil, fmt.Errorf("send DNS lookups into the tunnel: %w", err)
	}
	s := &session{
		box: b, cancel: cancel, started: time.Now(),
		traffic:    traffic,
		rules:      map[adapter.Rule]string{},
		proxyNames: map[string]string{},
		programs:   env.bypassPaths,
		meter:      meter{open: map[uuid.UUID][2]int64{}},
	}
	for i, r := range router.Rules() {
		if i < len(built.ruleNames) {
			s.rules[r] = built.ruleNames[i]
		}
	}
	for _, p := range c.Proxies {
		s.proxyNames[proxyTag(p)] = p.Name
	}
	go s.keepRecording(ctx, e.Stats)
	return s, nil
}

// inspect checks that the proxies answer and finds out which local programs
// must stay outside the tunnel.
func (e *Engine) inspect(ctx context.Context, proxies []config.Proxy) (environment, error) {
	env := environment{hasIPv6: hasIPv6(), ruleSetFile: e.geo.path, ownPaths: OwnPaths()}
	for _, p := range proxies {
		dialer := net.Dialer{Timeout: 8 * time.Second}
		conn, err := dialer.DialContext(ctx, "tcp", p.Address())
		if err != nil {
			return env, fmt.Errorf("can't reach the proxy %q at %s. Check that it is running and that the address is right (%w)", p.Name, p.Address(), err)
		}
		onThisPC := conn.RemoteAddr().(*net.TCPAddr).IP.Equal(conn.LocalAddr().(*net.TCPAddr).IP)
		conn.Close()
		if !onThisPC {
			continue
		}
		path, err := platform.ListenerPath(p.Port)
		if err != nil {
			e.Logs.Add("warn", fmt.Sprintf("Could not tell which program provides %s (%v). If the internet stops working, add a Direct rule for that program.", p.Address(), err))
			continue
		}
		e.Logs.Add("info", "Keeping the proxy program out of the tunnel: "+path)
		env.bypassPaths = append(env.bypassPaths, WithCores(path)...)
	}
	return env, nil
}

// OwnPaths returns the ways Windows may report this program's path: as it was
// started, which can be a short (8.3) or linked path, and the real one.
func OwnPaths() []string {
	self, err := os.Executable()
	if err != nil {
		return nil
	}
	if real, err := filepath.EvalSymlinks(self); err == nil && real != self {
		return []string{self, real}
	}
	return []string{self}
}

// ProxyMoved tells whether a different program provides a proxy by now. The
// new one would have to stay outside the tunnel as well.
func (e *Engine) ProxyMoved(c *config.Config) bool {
	e.mu.Lock()
	s := e.current
	e.mu.Unlock()
	if s == nil {
		return false
	}
	for _, p := range UsedProxies(c) {
		if ip := net.ParseIP(p.Host); p.Host != "localhost" && !ip.IsLoopback() {
			continue
		}
		// If nothing listens, the proxy is only restarting.
		if path, err := platform.ListenerPath(p.Port); err == nil && !slices.ContainsFunc(s.programs, func(known string) bool { return strings.EqualFold(known, path) }) {
			return true
		}
	}
	return false
}

func exactPaths(paths []string) []string {
	var out []string
	for _, p := range paths {
		out = append(out, "(?i)^"+regexp.QuoteMeta(p)+"$")
	}
	return out
}

func hasIPv6() bool {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Is6() && !ip.Is4In6() {
				return true
			}
		}
	}
	return false
}

func (e *Engine) closeCurrent() {
	e.mu.Lock()
	s := e.current
	e.current = nil
	e.mu.Unlock()
	if s != nil {
		s.record(e.Stats)
		e.Stats.Save()
		if e.Stuck != nil {
			defer time.AfterFunc(30*time.Second, e.Stuck).Stop()
		}
		platform.SetDNS("")
		if err := s.box.Close(); err != nil {
			e.Logs.Add("warn", "Closing the tunnel: "+err.Error())
		}
		s.cancel()
	}
}

// Stop disconnects, and cancels a connection attempt in progress.
func (e *Engine) Stop() {
	e.mu.Lock()
	if e.cancel != nil {
		e.cancel()
	}
	e.lastError = ""
	e.mu.Unlock()
	e.op.Lock()
	defer e.op.Unlock()
	e.closeCurrent()
	debug.FreeOSMemory()
}

func (e *Engine) State() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := State{Status: StatusOff, Error: e.lastError}
	if e.current != nil {
		s.Status = StatusOn
		s.Since = e.current.started.UnixMilli()
		s.Upload, s.Download = e.current.traffic.Total()
		s.Connections = e.current.traffic.ConnectionsLen()
	}
	if e.connecting {
		s.Status = StatusConnecting
	}
	return s
}

// Connections returns open connections and up to 500 recently closed ones,
// newest first.
func (e *Engine) Connections() []Connection {
	e.mu.Lock()
	s := e.current
	e.mu.Unlock()
	out := []Connection{}
	if s == nil {
		return out
	}
	for _, m := range s.traffic.Connections() {
		out = append(out, s.describe(m, false))
	}
	closed := s.traffic.ClosedConnections()
	if len(closed) > 500 {
		closed = closed[len(closed)-500:]
	}
	for _, m := range closed {
		out = append(out, s.describe(m, true))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start > out[j].Start })
	return out
}

func (s *session) describe(m *trafficcontrol.TrackerMetadata, closed bool) Connection {
	c := Connection{
		ID: m.ID.String(), Network: m.Metadata.Network, Host: m.Metadata.Domain,
		Dest: m.Metadata.Destination.String(), Rule: "Everything else",
		Upload: m.Upload.Load(), Download: m.Download.Load(),
		Start: m.CreatedAt.UnixMilli(), Closed: closed,
		Action: config.ActionDirect, Via: "Direct",
	}
	if m.Rule != nil {
		c.Rule = s.rules[m.Rule]
	}
	if name, ok := s.proxyNames[m.Outbound]; ok {
		c.Action, c.Via = config.ActionProxy, name
	}
	if m.Metadata.ProcessInfo != nil {
		c.App = m.Metadata.ProcessInfo.ProcessPath
	}
	return c
}

func (e *Engine) CloseConnection(id string) {
	e.mu.Lock()
	s := e.current
	e.mu.Unlock()
	if u, err := uuid.FromString(id); err == nil && s != nil {
		if t := s.traffic.Connection(u); t != nil {
			t.Close()
		}
	}
}

type LogLine struct {
	Seq   int64  `json:"seq"`
	Time  int64  `json:"time"`
	Level string `json:"level"`
	Text  string `json:"text"`
}

// LogBuffer keeps the latest log lines in memory. It implements sing-box's
// log.PlatformWriter.
type LogBuffer struct {
	level atomic.Int32 // sing-box sends every level; the rest is dropped here
	mu    sync.Mutex
	lines []LogLine // ring
	next  int64
}

func newLogBuffer(size int) *LogBuffer { return &LogBuffer{lines: make([]LogLine, size)} }

var (
	ansi      = regexp.MustCompile("\x1b\\[[0-9;]*m")
	logPrefix = regexp.MustCompile(`^[A-Z]+\[\d+\] `)
)

func (b *LogBuffer) WriteMessage(level log.Level, message string) {
	if int32(level) > b.level.Load() {
		return
	}
	if strings.IndexByte(message, 0x1b) >= 0 {
		message = ansi.ReplaceAllString(message, "")
	}
	b.Add(log.FormatLevel(level), logPrefix.ReplaceAllString(message, ""))
}

func (b *LogBuffer) Add(level, text string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lines[b.next%int64(len(b.lines))] = LogLine{b.next, time.Now().UnixMilli(), level, strings.TrimSpace(text)}
	b.next++
}

// Since returns the lines with a sequence number of at least seq.
func (b *LogBuffer) Since(seq int64) []LogLine {
	b.mu.Lock()
	defer b.mu.Unlock()
	seq = max(seq, b.next-int64(len(b.lines)), 0)
	out := []LogLine{}
	for ; seq < b.next; seq++ {
		out = append(out, b.lines[seq%int64(len(b.lines))])
	}
	return out
}
