// Package share lets other computers use this one's internet connections. It
// opens an SSH connection to each server and offers a proxy there that only
// the server itself can reach.
package share

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/arashnm80/arash-vpn/internal/config"

	"golang.org/x/crypto/ssh"
)

const (
	StatusConnecting = "connecting"
	StatusOn         = "on"
	StatusWaiting    = "waiting" // connected, but the VPN's proxy does not answer
	StatusFailed     = "failed"  // and trying again

	LocalID = "local" // the state of the proxy on this computer
)

type State struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// timing is a variable for the tests.
var timing = struct{ setup, check, answer, quick, firstRetry, lastRetry time.Duration }{
	setup: 30 * time.Second, check: 20 * time.Second, answer: 15 * time.Second, quick: 5 * time.Second,
	firstRetry: time.Second, lastRetry: 30 * time.Second,
}

// job is one thing to keep running.
type job struct {
	config.Share
	upstream string // address of the VPN's proxy; empty for the direct exit
}

type task struct {
	job    job
	nudge  chan struct{} // the network may have changed
	cancel context.CancelFunc
	done   chan struct{}
}

// Manager runs the shares that the settings ask for, each exactly once.
type Manager struct {
	log    func(level, text string)
	file   string // which server processes held our listeners
	direct *direct
	exit   *proxy // the direct exit, for the servers

	op    sync.Mutex // one change at a time
	tasks map[string]*task

	mu     sync.Mutex
	states map[string]State
	owners map[string]owner
}

func NewManager(dir string, servers func() []netip.AddrPort, log func(level, text string)) *Manager {
	m := &Manager{log: log, file: filepath.Join(dir, "shares.json"), tasks: map[string]*task{}, states: map[string]State{}, owners: map[string]owner{}}
	data, _ := os.ReadFile(m.file)
	json.Unmarshal(data, &m.owners)
	m.direct = &direct{servers: servers}
	return m
}

func (m *Manager) dialPublic(ctx context.Context, address string) (net.Conn, error) {
	return m.direct.dial(ctx, address, true)
}

// Set starts, restarts and stops shares until they are what c says.
func (m *Manager) Set(c *config.Config) error {
	m.op.Lock()
	defer m.op.Unlock()
	want := map[string]job{}
	if c.Settings.DirectPort != 0 {
		want[LocalID] = job{Share: config.Share{ID: LocalID, Port: c.Settings.DirectPort}}
	}
	for _, s := range c.Shares {
		if !s.Enabled {
			continue
		}
		j := job{Share: s}
		if s.Exit == config.ActionProxy {
			p, ok := c.FindProxy(s.ProxyID)
			if !ok {
				continue // Validate does not let this happen
			}
			j.upstream = p.Address()
		}
		want[s.ID] = j
	}
	for id, t := range m.tasks {
		if j, ok := want[id]; !ok || !reflect.DeepEqual(j, t.job) {
			t.cancel()
			<-t.done
			delete(m.tasks, id)
			m.mu.Lock()
			delete(m.states, id)
			m.mu.Unlock()
		}
	}
	if len(want) == 0 {
		m.release()
		return nil
	}
	if m.exit == nil {
		d, err := newDirect(m.direct.servers, func() { go m.Nudge() })
		if err != nil {
			return fmt.Errorf("watch the network adapters: %w", err)
		}
		m.direct = d
		m.exit = newProxy(m.dialPublic)
	}
	for id, j := range want {
		if m.tasks[id] != nil {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		t := &task{job: j, nudge: make(chan struct{}, 1), cancel: cancel, done: make(chan struct{})}
		m.tasks[id] = t
		m.set(id, StatusConnecting, nil)
		go func() {
			defer close(t.done)
			m.keep(ctx, j, t.nudge)
		}()
	}
	return nil
}

func (m *Manager) release() {
	if m.exit != nil {
		m.exit.Close()
		m.direct.Close()
		m.exit = nil
	}
}

// Close stops every share.
func (m *Manager) Close() {
	m.op.Lock()
	defer m.op.Unlock()
	for _, t := range m.tasks {
		t.cancel()
	}
	for id, t := range m.tasks {
		<-t.done
		delete(m.tasks, id)
	}
	m.release()
}

// Nudge makes every share check its connection now, or try again now. Use it
// when the computer has woken up or its network has changed.
func (m *Manager) Nudge() {
	m.op.Lock()
	defer m.op.Unlock()
	for _, t := range m.tasks {
		select {
		case t.nudge <- struct{}{}:
		default:
		}
	}
}

func (m *Manager) States() map[string]State {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]State, len(m.states))
	for id, s := range m.states {
		out[id] = s
	}
	return out
}

func (m *Manager) set(id, status string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := State{Status: status}
	if err != nil {
		s.Error = err.Error()
	}
	m.states[id] = s
}

// keep runs a job again and again until ctx ends.
func (m *Manager) keep(ctx context.Context, j job, nudge <-chan struct{}) {
	name, once := j.Name, m.serveRemote
	if j.ID == LocalID {
		name, once = "Direct proxy on this computer", m.serveLocal
	}
	wait, last := timing.firstRetry, ""
	for {
		start := time.Now()
		err := once(ctx, j, nudge)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			wait, last = timing.firstRetry, ""
		}
		m.set(j.ID, StatusFailed, err)
		if err.Error() != last { // not the same line every 30 seconds
			last = err.Error()
			m.log("warn", "Share "+name+": "+last)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
			wait = min(wait*2, timing.lastRetry)
		case <-nudge:
			wait = timing.firstRetry
		}
	}
}

func (m *Manager) serveLocal(ctx context.Context, j job, _ <-chan struct{}) error {
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(j.Port)))
	if err != nil {
		return fmt.Errorf("port %d on this computer can't be used: %w", j.Port, err)
	}
	p := newProxy(func(ctx context.Context, address string) (net.Conn, error) { return m.direct.dial(ctx, address, false) })
	defer p.Close()
	m.set(j.ID, StatusOn, nil)
	return serve(ctx, l, p.handle)
}

// serve accepts connections until ctx or the listener ends, then closes them all.
func serve(ctx context.Context, l net.Listener, handle func(net.Conn)) error {
	defer context.AfterFunc(ctx, func() { l.Close() })()
	defer l.Close()
	var mu sync.Mutex
	open := map[net.Conn]bool{}
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for c := range open {
			c.Close()
		}
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			return errors.Join(errors.New("the connection was lost"), ctx.Err())
		}
		t := &tracked{Conn: c}
		t.gone = func() { mu.Lock(); delete(open, t); mu.Unlock() }
		mu.Lock()
		open[t] = true
		mu.Unlock()
		go handle(t)
	}
}

type tracked struct {
	net.Conn
	once sync.Once
	gone func()
}

func (t *tracked) Close() error {
	err := t.Conn.Close()
	t.once.Do(func() { go t.gone() })
	return err
}

func (t *tracked) CloseWrite() error {
	if half, ok := t.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return t.Close()
}

// serveRemote connects to the server, offers the proxy there and returns when
// that has stopped working.
func (m *Manager) serveRemote(ctx context.Context, j job, nudge <-chan struct{}) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	t, err := findTarget(ctx, j.Server)
	if err != nil {
		return err
	}
	cfg, closeAgent, err := t.clientConfig()
	if err != nil {
		return err
	}
	defer closeAgent()
	raw, err := m.direct.dial(ctx, t.address, false)
	if err != nil {
		return fmt.Errorf("connect to %s: %w", t.name, err)
	}
	defer raw.Close()
	defer context.AfterFunc(ctx, func() { raw.Close() })()
	raw.SetDeadline(time.Now().Add(timing.setup)) // for everything until it works
	conn, channels, requests, err := ssh.NewClientConn(raw, t.hostKey, cfg)
	if err != nil {
		return fmt.Errorf("log in to %s: %w", t.name, err)
	}
	client := ssh.NewClient(conn, channels, requests)
	defer client.Close()

	key := fmt.Sprintf("%s:%d", t.address, j.Port)
	l, err := m.listen(ctx, client, key, j.Port)
	if err != nil {
		return err
	}
	defer l.Close()
	raw.SetDeadline(time.Time{})

	handle := m.exit.handle
	if j.upstream != "" {
		handle = func(c net.Conn) {
			defer c.Close()
			up, err := m.dialUpstream(ctx, j.upstream)
			if err != nil {
				return // never another way out
			}
			defer up.Close()
			relay(c, up)
		}
	}
	m.set(j.ID, StatusOn, nil)
	m.log("info", "Share "+j.Name+" is working")
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		cancel(m.watch(ctx, client, j, nudge))
	}()
	err = serve(ctx, l, handle)
	cause := context.Cause(ctx)
	cancel(nil)
	<-watched // so that it does not report on a share that has ended
	if cause != nil && !errors.Is(cause, context.Canceled) {
		return cause
	}
	return err
}

// listen opens the port on the server, and makes sure that it is not open to others.
func (m *Manager) listen(ctx context.Context, client *ssh.Client, key string, port int) (net.Listener, error) {
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	l, err := client.Listen("tcp", address)
	if err != nil {
		m.mu.Lock()
		last := m.owners[key]
		m.mu.Unlock()
		clearLeftover(client, port, last)
		for range 5 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
			if l, err = client.Listen("tcp", address); err == nil {
				break
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("port %d on the server is in use by something else, or the server does not allow forwarding", port)
	}
	self, addresses, err := inspect(client, port)
	if err != nil || len(addresses) == 0 {
		l.Close()
		return nil, errors.Join(fmt.Errorf("could not check that port %d is closed to others on the server", port), err)
	}
	for _, a := range addresses {
		if !isLoopback(a) {
			l.Close()
			return nil, fmt.Errorf("port %d would be open to the internet on the server; set GatewayPorts to no in its sshd_config", port)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.owners[key] = self
	data, _ := json.Marshal(m.owners)
	config.WriteFile(m.file, data)
	return l, nil
}

func (m *Manager) dialUpstream(ctx context.Context, address string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(address)
	if ip := net.ParseIP(host); host == "localhost" || ip.IsLoopback() {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
	}
	return m.direct.dial(ctx, address, false)
}

// watch returns when the share has stopped carrying traffic.
func (m *Manager) watch(ctx context.Context, client *ssh.Client, j job, nudge <-chan struct{}) error {
	failures := 0
	for {
		answer := timing.answer
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(timing.check):
		case <-nudge:
			answer = timing.quick
		}
		if err := within(ctx, answer, func() error {
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			return err
		}); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("the server stopped answering")
		}
		if j.upstream != "" { // reconnecting would not help if this is down
			if err := within(ctx, timing.answer, func() error { return greet(m.dialUpstream(ctx, j.upstream)) }); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				m.set(j.ID, StatusWaiting, fmt.Errorf("the VPN's proxy at %s does not answer", j.upstream))
				continue
			}
		}
		// From the server through its own port, as a program there would.
		err := within(ctx, timing.answer, func() error { return greet(client.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(j.Port)))) })
		var refused *ssh.OpenChannelError
		if errors.As(err, &refused) && refused.Reason == ssh.Prohibited {
			err = nil // the server only allows the other direction, so this can't be tested
		}
		if err == nil {
			failures = 0
			m.set(j.ID, StatusOn, nil)
			continue
		}
		if failures++; failures == 2 {
			return errors.New("connected, but no traffic got through")
		}
	}
}

// greet checks that a SOCKS5 proxy answers.
func greet(c net.Conn, err error) error {
	if err != nil {
		return err
	}
	defer c.Close()
	defer time.AfterFunc(20*time.Second, func() { c.Close() }).Stop()
	if _, err := c.Write([]byte{5, 2, 0, 2}); err != nil {
		return err
	}
	var b [2]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return err
	}
	if b[0] != 5 {
		return errors.New("not a SOCKS5 proxy")
	}
	return nil
}

func within(ctx context.Context, d time.Duration, f func() error) error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return errors.New("no answer")
	}
}
