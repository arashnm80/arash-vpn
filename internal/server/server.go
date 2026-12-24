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
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/arashnm80/arash-vpn/internal/config"
	"github.com/arashnm80/arash-vpn/internal/engine"
	"github.com/arashnm80/arash-vpn/internal/platform"
	"github.com/arashnm80/arash-vpn/internal/proxytest"
)

//go:embed web
var web embed.FS

type Server struct {
	Engine *engine.Engine
	Quit   chan struct{}

	dir   string
	token string
	host  string

	mu      sync.Mutex
	cfg     *config.Config
	applied []byte             // the config the tunnel was started with
	waiting context.CancelFunc // stops the start-up connection loop
	quit    sync.Once
}

func (s *Server) configPath() string { return filepath.Join(s.dir, "config.json") }
func sessionPath(dir string) string  { return filepath.Join(dir, "session.json") }
func (s *Server) URL() string        { return "http://" + s.host + "/#" + s.token }

type sessionFile struct {
	Host  string `json:"host"`
	Token string `json:"token"`
}

// Running returns the page of an instance that is already running, if any.
func Running(dir string) (string, bool) {
	data, err := os.ReadFile(sessionPath(dir))
	var f sessionFile
	if err != nil || json.Unmarshal(data, &f) != nil {
		return "", false
	}
	req, err := http.NewRequest(http.MethodGet, "http://"+f.Host+"/api/state", nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("X-Token", f.Token)
	resp, err := (&http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}).Do(req)
	if err != nil {
		return "", false
	}
	resp.Body.Close()
	return "http://" + f.Host + "/#" + f.Token, resp.StatusCode == http.StatusOK
}

// Start loads the config and serves the control page on a loopback port.
func Start(dir string) (*Server, error) {
	s := &Server{Engine: engine.New(dir), Quit: make(chan struct{}), dir: dir}
	cfg, err := config.Load(s.configPath())
	if err != nil {
		return nil, err
	}
	s.cfg = cfg
	raw := make([]byte, 24)
	rand.Read(raw)
	s.token = hex.EncodeToString(raw)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s.host = l.Addr().String()
	data, _ := json.Marshal(sessionFile{s.host, s.token})
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(sessionPath(dir), data, 0o600); err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	go srv.Serve(l)
	return s, nil
}

func (s *Server) Close() {
	s.Disconnect()
	os.Remove(sessionPath(s.dir))
}

func (s *Server) RequestQuit() { s.quit.Do(func() { close(s.Quit) }) }

func (s *Server) AutoConnect() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.Settings.AutoConnect
}

func fingerprint(c *config.Config) []byte {
	copied := *c
	copied.Settings.AutoConnect = false
	data, _ := json.Marshal(copied)
	return data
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
	return s.connect()
}

func (s *Server) connect() error {
	s.mu.Lock()
	cfg := s.cfg // replaced, never modified, by updates
	s.mu.Unlock()
	if err := s.Engine.Start(cfg); err != nil {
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
	ctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.waiting = cancel
	s.mu.Unlock()
	go func() {
		for ctx.Err() == nil && s.connect() != nil {
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}
		}
	}()
}

func (s *Server) Disconnect() {
	s.stopWaiting()
	s.Engine.Stop()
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
			Pending bool `json:"pending"`
			Waiting bool `json:"waiting"`
			// SystemProxy is set when Windows sends apps to a proxy directly.
			SystemProxy string `json:"systemProxy,omitempty"`
		}{st, pending, waiting, platform.SystemProxy()})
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
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := c.Save(s.configPath()); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		s.cfg = c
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
	api.HandleFunc("POST /api/quit", func(w http.ResponseWriter, r *http.Request) {
		reply(w, struct{}{})
		s.RequestQuit()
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
