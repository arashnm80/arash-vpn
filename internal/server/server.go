// Package server is the local control API and the page that uses it.
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/arashnm80/arash-vpn/internal/config"
	"github.com/arashnm80/arash-vpn/internal/engine"
	"github.com/arashnm80/arash-vpn/internal/fetch"
	"github.com/arashnm80/arash-vpn/internal/killswitch"
	"github.com/arashnm80/arash-vpn/internal/platform"
	"github.com/arashnm80/arash-vpn/internal/proxytest"
	"github.com/arashnm80/arash-vpn/internal/share"
	"github.com/arashnm80/arash-vpn/internal/update"
)

//go:embed web
var web embed.FS

type Server struct {
	Engine *engine.Engine
	Update *update.Updater
	Quit   chan struct{}

	dir   string
	token string
	host  string
	http  *http.Server

	mu         sync.Mutex
	cfg        *config.Config
	applied    []byte             // the config the tunnel was started with
	wanted     bool               // the user wants to be connected
	waiting    context.CancelFunc // stops the start-up connection loop
	quit       sync.Once
	restart    *Restart
	connecting sync.Mutex // one attempt at a time; taken before change
	change     sync.Mutex // one config change at a time; taken before mu
	guard      guard
	shares     *share.Manager
}

func (s *Server) configPath() string { return filepath.Join(s.dir, "config.json") }
func sessionPath(dir string) string  { return filepath.Join(dir, "session.json") }
func (s *Server) URL() string        { return "http://" + s.host + "/#" + s.token }

type sessionFile struct {
	Host  string `json:"host"`
	Token string `json:"token"`
	PID   int    `json:"pid"`
}

// Restart says how to come back after an update.
type Restart struct{ Connect bool }

// Running returns the page of an instance that is already running, if any.
func Running(dir string) (string, bool) {
	resp, ok := connectTo(dir, http.MethodGet, "/api/state")
	if !ok {
		return "", false
	}
	resp.Body.Close()
	return "http://" + resp.Request.URL.Host + "/#" + resp.Request.Header.Get("X-Token"), true
}

// connectTo calls the instance that uses this folder, if it is running.
func connectTo(dir, method, path string) (*http.Response, bool) {
	data, err := os.ReadFile(sessionPath(dir))
	var f sessionFile
	if err != nil || json.Unmarshal(data, &f) != nil {
		return nil, false
	}
	req, err := http.NewRequest(method, "http://"+f.Host+path, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("X-Token", f.Token)
	resp, err := (&http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}).Do(req)
	if err != nil {
		return nil, false
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, false
	}
	return resp, true
}

// Start loads the config and serves the control page on a loopback port. With
// resume it takes over the address and token of the instance that just ended,
// so that a window left open carries on; resumed tells if that worked.
func Start(dir, version string, resume bool) (s *Server, resumed bool, err error) {
	s = &Server{Engine: engine.New(dir), Update: update.New(version), Quit: make(chan struct{}), dir: dir}
	s.Engine.Stuck = s.stuck
	cfg, damaged, err := config.Load(s.configPath())
	if err != nil {
		return nil, false, err
	}
	s.cfg = cfg
	if damaged != nil {
		s.Engine.Logs.Add("warn", "The settings file was damaged, so its copy is used: "+damaged.Error())
		cfg.Save(s.configPath())
	}
	raw := make([]byte, 24)
	rand.Read(raw)
	s.token = hex.EncodeToString(raw)
	var l net.Listener
	if resume {
		var old sessionFile
		data, _ := os.ReadFile(sessionPath(dir))
		if json.Unmarshal(data, &old) == nil && len(old.Token) == len(s.token) {
			if l, err = net.Listen("tcp", old.Host); err == nil {
				s.token, resumed = old.Token, true
			}
		}
	}
	if !resumed {
		if l, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			return nil, false, err
		}
	}
	s.host = l.Addr().String()
	data, _ := json.Marshal(sessionFile{s.host, s.token, os.Getpid()})
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	if err := config.WriteFile(sessionPath(dir), data); err != nil {
		return nil, false, err
	}
	s.Engine.Stats.Enable(cfg.Settings.Statistics)
	s.shares = share.NewManager(dir, func() []netip.AddrPort { return killswitch.SystemServers(engine.TunnelPrefixes()) }, s.Engine.Logs.Add)
	s.startGuard()
	s.http = &http.Server{Handler: s.handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	go s.http.Serve(l)
	go s.Update.Cleanup()
	go s.watchUpdates()
	s.runShares(cfg)
	go s.watch()
	go s.answering()
	return s, resumed, nil
}

func (s *Server) Close() {
	s.RequestQuit()
	s.shares.Close()
	s.stopWaiting()
	s.Engine.Stop()
	s.tunnelChanged()
	s.http.Close()
	s.stopResolver()           // the filters stay
	if s.Restarting() == nil { // a new version picks the session up
		os.Remove(sessionPath(s.dir))
	}
}

// Restarting is non-nil when the app should start again after it has closed.
func (s *Server) Restarting() *Restart {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restart
}

func (s *Server) updateSource() ([]*http.Client, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fetch.Clients(s.cfg.Proxies), s.cfg.Settings.UpdateToken
}

// watchUpdates looks for a new version shortly after the start and then daily.
func (s *Server) watchUpdates() {
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-s.Quit:
			return
		case <-timer.C:
		}
		s.mu.Lock()
		wanted := s.cfg.Settings.CheckUpdate
		s.mu.Unlock()
		if wanted {
			clients, token := s.updateSource()
			if err := s.Update.Check(context.Background(), clients, token); err != nil {
				s.Engine.Logs.Add("info", "Checking for updates: "+err.Error())
			}
		}
		timer.Reset(24 * time.Hour)
	}
}

// Blocking reports whether traffic outside the tunnel is blocked.
func (s *Server) Blocking() bool { return s.guard.state().Active }

// InstallUpdate installs the latest version and restarts into it, connected
// if the app is connected now.
func (s *Server) InstallUpdate() error {
	clients, token := s.updateSource()
	if err := s.Update.Install(context.Background(), clients, token); err != nil {
		s.Engine.Logs.Add("error", "Update: "+err.Error())
		return err
	}
	on := s.Engine.State().Status != engine.StatusOff
	s.mu.Lock()
	s.restart = &Restart{Connect: on || s.waiting != nil}
	s.mu.Unlock()
	s.RequestQuit()
	return nil
}

func (s *Server) RequestQuit() { s.quit.Do(func() { close(s.Quit) }) }

// UserQuit is for when the user chose to quit. After any other end, such as a
// crash or Windows shutting down, the next start connects again.
func (s *Server) UserQuit() {
	s.want(false)
	s.RequestQuit()
}

func (s *Server) AutoConnect() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.Settings.AutoConnect || wasConnected(s.dir)
}

func fingerprint(c *config.Config) []byte {
	copied := *c
	copied.Settings.AutoConnect = false
	copied.Settings.CheckUpdate = false
	copied.Settings.KillSwitch = false
	copied.Settings.Statistics = false
	copied.Settings.DirectPort, copied.Shares = 0, nil
	copied.Settings.UpdateToken = ""
	data, _ := json.Marshal(copied)
	return data
}

// runShares does not depend on the tunnel: the shares only end with the app.
func (s *Server) runShares(c *config.Config) {
	if err := s.shares.Set(c); err != nil {
		s.Engine.Logs.Add("error", "Shares: "+err.Error())
	}
}

func (s *Server) stopWaiting() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.waiting != nil {
		s.waiting()
		s.waiting = nil
	}
}

func (s *Server) Connect() error {
	s.stopWaiting()
	err := s.connect(context.Background())
	if err == nil {
		s.want(true)
	}
	return err
}

func (s *Server) connect(ctx context.Context) error {
	s.connecting.Lock()
	defer s.connecting.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	s.change.Lock()
	s.mu.Lock()
	cfg := s.cfg // replaced, never modified, by updates
	s.mu.Unlock()
	var err error
	if cfg.Settings.KillSwitch {
		err = s.block(cfg) // the proxy program may be a different one by now
	}
	s.change.Unlock()
	if err != nil {
		s.Engine.Logs.Add("error", "Blocking traffic outside the tunnel: "+err.Error())
		return err
	}
	err = s.Engine.Start(cfg)
	if err == nil && ctx.Err() != nil { // disconnected in the meantime
		s.Engine.Stop()
		err = ctx.Err()
	}
	s.tunnelChanged()
	if err != nil {
		s.Engine.Logs.Add("error", err.Error())
		return err
	}
	s.mu.Lock()
	s.applied = fingerprint(cfg)
	s.mu.Unlock()
	return nil
}

// ConnectWhenReady keeps trying, because at sign-in the network or a local
// proxy program may not be up yet.
func (s *Server) ConnectWhenReady() {
	s.want(true)
	s.keepTrying()
}

// keepTrying does nothing if the user does not want to be connected any more.
func (s *Server) keepTrying() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.wanted {
		return
	}
	if s.waiting != nil {
		s.waiting()
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.waiting = cancel
	go func() {
		defer cancel()
		for ctx.Err() == nil {
			if s.connect(ctx) == nil {
				s.mu.Lock()
				if ctx.Err() == nil {
					s.waiting = nil
				}
				s.mu.Unlock()
				return
			}
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}
		}
	}()
}

func (s *Server) Disconnect() {
	s.want(false)
	s.stopWaiting()
	s.Engine.Stop()
	s.tunnelChanged()
}

type apiError struct {
	Error string `json:"error"`
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(apiError{err.Error()})
}

func read(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20))
	if err := d.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, fmt.Errorf("unreadable request: %w", err))
		return false
	}
	return true
}

func (s *Server) handler() http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		st := s.Engine.State()
		s.mu.Lock()
		pending := st.Status == engine.StatusOn && !bytes.Equal(s.applied, fingerprint(s.cfg))
		waiting := s.waiting != nil && st.Status != engine.StatusOn
		s.mu.Unlock()
		reply(w, struct {
			engine.State
			OS      string `json:"os"`
			Pending bool   `json:"pending"`
			Waiting bool   `json:"waiting"`
			// SystemProxy is set when Windows sends apps to a proxy directly.
			SystemProxy string                 `json:"systemProxy,omitempty"`
			KillSwitch  guardState             `json:"killSwitch"`
			Update      update.Status          `json:"update"`
			Shares      map[string]share.State `json:"shares"`
		}{st, runtime.GOOS, pending, waiting, platform.SystemProxy(), s.guard.state(), s.Update.Status(), s.shares.States()})
	})
	api.HandleFunc("GET /api/config", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		reply(w, s.cfg)
	})
	api.HandleFunc("PUT /api/config", func(w http.ResponseWriter, r *http.Request) {
		c := new(config.Config)
		if !read(w, r, c) {
			return
		}
		if err := c.Validate(); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		s.change.Lock()
		defer s.change.Unlock()
		if err := s.setConfig(c); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		reply(w, c)
	})
	api.HandleFunc("POST /api/connect", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Connect(); err != nil {
			fail(w, http.StatusConflict, err)
			return
		}
		reply(w, s.Engine.State())
	})
	api.HandleFunc("POST /api/disconnect", func(w http.ResponseWriter, r *http.Request) {
		s.Disconnect()
		reply(w, s.Engine.State())
	})
	api.HandleFunc("GET /api/connections", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.Engine.Connections())
	})
	api.HandleFunc("DELETE /api/connections/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.Engine.CloseConnection(r.PathValue("id"))
		reply(w, struct{}{})
	})
	api.HandleFunc("GET /api/statistics", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		days, _ := strconv.Atoi(q.Get("days"))
		only := map[string]string{}
		for _, column := range []string{"app", "site", "rule", "route", "day"} {
			if q.Has(column) {
				only[column] = q.Get(column)
			}
		}
		reply(w, s.Engine.Stats.Report(days, q.Get("by"), only))
	})
	api.HandleFunc("DELETE /api/statistics", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Engine.Stats.Clear(); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		reply(w, struct{}{})
	})
	api.HandleFunc("GET /api/logs", func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		reply(w, s.Engine.Logs.Since(since))
	})
	api.HandleFunc("GET /api/processes", func(w http.ResponseWriter, r *http.Request) {
		list, err := platform.Processes()
		if err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		reply(w, list)
	})
	api.HandleFunc("POST /api/test", func(w http.ResponseWriter, r *http.Request) {
		var p config.Proxy
		if !read(w, r, &p) {
			return
		}
		if err := p.Validate(); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		reply(w, proxytest.Run(r.Context(), p))
	})
	type autostart struct {
		Supported bool `json:"supported"`
		Enabled   bool `json:"enabled"`
	}
	api.HandleFunc("GET /api/autostart", func(w http.ResponseWriter, r *http.Request) {
		reply(w, autostart{platform.AutostartSupported(), platform.AutostartEnabled()})
	})
	api.HandleFunc("PUT /api/autostart", func(w http.ResponseWriter, r *http.Request) {
		var a autostart
		if !read(w, r, &a) {
			return
		}
		if err := platform.SetAutostart(a.Enabled); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		reply(w, autostart{platform.AutostartSupported(), platform.AutostartEnabled()})
	})
	api.HandleFunc("POST /api/update/check", func(w http.ResponseWriter, r *http.Request) {
		clients, token := s.updateSource()
		if err := s.Update.Check(r.Context(), clients, token); err != nil {
			fail(w, http.StatusBadGateway, err)
			return
		}
		reply(w, s.Update.Status())
	})
	api.HandleFunc("POST /api/update/install", func(w http.ResponseWriter, r *http.Request) {
		go s.InstallUpdate() // progress and errors are part of the state
		reply(w, struct{}{})
	})
	api.HandleFunc("POST /api/unblock", func(w http.ResponseWriter, r *http.Request) {
		if err := s.AllowTraffic(); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		reply(w, struct{}{})
	})
	api.HandleFunc("POST /api/quit", func(w http.ResponseWriter, r *http.Request) {
		reply(w, struct{}{})
		s.UserQuit()
	})

	files, _ := fs.Sub(web, "web")
	static := http.FileServerFS(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Checking Host stops other websites from reaching this server
		// through a name that resolves to 127.0.0.1.
		if r.Host != s.host {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
		if len(r.URL.Path) < 5 || r.URL.Path[:5] != "/api/" {
			static.ServeHTTP(w, r)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Token")), []byte(s.token)) != 1 {
			fail(w, http.StatusUnauthorized, errors.New("open this window again from the tray icon"))
			return
		}
		api.ServeHTTP(w, r)
	})
}
