package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/arashnm80/arash-vpn/internal/config"

	"github.com/gofrs/uuid/v5"
	"golang.org/x/net/publicsuffix"
)

const (
	statsDays  = 90   // kept on disk
	statsRows  = 2000 // per day; the rest of a day is added up under otherSites
	otherSites = "Other"
	dayFormat  = "2006-01-02"
)

// Usage is what one app did with one site by one rule on one day.
type Usage struct {
	App      string `json:"app"`
	Site     string `json:"site"`
	Rule     string `json:"rule"`
	Route    string `json:"route"`
	Action   string `json:"action"`
	Upload   int64  `json:"upload"`
	Download int64  `json:"download"`
	Count    int64  `json:"count"` // connections
}

type usageKey struct{ app, site, rule, route, action string }

// Stats adds traffic up per day, in one small file for each day.
type Stats struct {
	dir string
	now func() time.Time

	mu    sync.Mutex
	on    bool
	day   string
	rows  map[usageKey]*Usage
	dirty bool
}

func newStats(dir string) *Stats {
	s := &Stats{dir: dir, now: time.Now}
	s.turn()
	return s
}

func (s *Stats) Enable(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.on = on
}

func (s *Stats) path(day string) string { return filepath.Join(s.dir, day+".json") }

func (s *Stats) read(day string) []Usage {
	var list []Usage
	data, _ := os.ReadFile(s.path(day))
	json.Unmarshal(data, &list) // a damaged day counts as empty
	return list
}

// turn starts a new day if there is one. The caller holds mu.
func (s *Stats) turn() {
	today := s.now().Format(dayFormat)
	if today == s.day {
		return
	}
	s.write()
	s.day, s.rows = today, map[usageKey]*Usage{}
	for _, u := range s.read(today) {
		s.rows[usageKey{u.App, u.Site, u.Rule, u.Route, u.Action}] = &u
	}
	oldest := s.now().AddDate(0, 0, 1-statsDays).Format(dayFormat)
	files, _ := filepath.Glob(filepath.Join(s.dir, "????-??-??.json"))
	for _, f := range files {
		if strings.TrimSuffix(filepath.Base(f), ".json") < oldest {
			os.Remove(f)
		}
	}
}

// write saves today's totals. The caller holds mu.
func (s *Stats) write() {
	if !s.dirty {
		return
	}
	list := make([]Usage, 0, len(s.rows))
	for _, u := range s.rows {
		list = append(list, *u)
	}
	data, err := json.Marshal(list)
	if err == nil && os.MkdirAll(s.dir, 0o700) == nil && config.WriteFile(s.path(s.day), data) == nil {
		s.dirty = false
	}
}

func (s *Stats) Save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.write()
}

func (s *Stats) add(u Usage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.on || u.Upload|u.Download|u.Count == 0 {
		return
	}
	s.turn()
	key := usageKey{u.App, u.Site, u.Rule, u.Route, u.Action}
	row := s.rows[key]
	if row == nil && len(s.rows) >= statsRows {
		key.site, u.Site = otherSites, otherSites
		row = s.rows[key]
	}
	if row == nil {
		row = &Usage{App: u.App, Site: u.Site, Rule: u.Rule, Route: u.Route, Action: u.Action}
		s.rows[key] = row
	}
	row.Upload += u.Upload
	row.Download += u.Download
	row.Count += u.Count
	s.dirty = true
}

// Clear forgets everything.
func (s *Stats) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows, s.dirty = map[usageKey]*Usage{}, false
	files, _ := filepath.Glob(filepath.Join(s.dir, "????-??-??.json"))
	for _, f := range files {
		if err := os.Remove(f); err != nil {
			return err
		}
	}
	return nil
}

// Total is one line of a report.
type Total struct {
	Name     string `json:"name"`
	Action   string `json:"action,omitempty"` // of a route
	Upload   int64  `json:"upload"`
	Download int64  `json:"download"`
	Count    int64  `json:"count"`
}

func (u *Usage) value(column, day string) string {
	switch column {
	case "app":
		return u.App
	case "site":
		return u.Site
	case "rule":
		return u.Rule
	case "route":
		return u.Route
	case "day":
		return day
	}
	return ""
}

// Report adds up the last days by one column: app, site, rule, route or day.
// Only traffic that has the given value in every column of only counts.
func (s *Stats) Report(days int, by string, only map[string]string) []Total {
	s.mu.Lock()
	s.turn()
	s.write()
	now := s.now()
	s.mu.Unlock()
	totals := map[string]*Total{}
	for i := range min(max(days, 1), statsDays) {
		day := now.AddDate(0, 0, -i).Format(dayFormat)
	rows:
		for _, u := range s.read(day) {
			for column, want := range only {
				if u.value(column, day) != want {
					continue rows
				}
			}
			name := u.value(by, day)
			t := totals[name]
			if t == nil {
				t = &Total{Name: name}
				if by == "route" {
					t.Action = u.Action
				}
				totals[name] = t
			}
			t.Upload += u.Upload
			t.Download += u.Download
			t.Count += u.Count
		}
	}
	out := make([]Total, 0, len(totals))
	for _, t := range totals {
		out = append(out, *t)
	}
	slices.SortFunc(out, func(a, b Total) int {
		return cmp.Or(cmp.Compare(b.Upload+b.Download, a.Upload+a.Download), cmp.Compare(a.Name, b.Name))
	})
	return out
}

// siteOf shortens a host name to the part that somebody owns, such as
// example.co.uk, so that one site is one line.
func siteOf(host, dest string) string {
	if host == "" {
		if a, err := netip.ParseAddrPort(dest); err == nil {
			return a.Addr().String()
		}
		return dest
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if site, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return site
	}
	return host
}

// meter reports what the connections of a session have carried since last time.
type meter struct {
	mu     sync.Mutex
	open   map[uuid.UUID][2]int64
	closed map[uuid.UUID]bool
}

func (s *session) record(stats *Stats) {
	m := &s.meter
	m.mu.Lock()
	defer m.mu.Unlock()
	take := func(c Connection, id uuid.UUID) {
		before, known := m.open[id]
		u := Usage{
			App: c.App, Site: siteOf(c.Host, c.Dest), Rule: c.Rule, Route: c.Via, Action: c.Action,
			Upload: c.Upload - before[0], Download: c.Download - before[1],
		}
		if !known {
			u.Count = 1
		}
		stats.add(u)
		m.open[id] = [2]int64{c.Upload, c.Download}
	}
	for _, c := range s.traffic.Connections() {
		take(s.describe(c, false), c.ID)
	}
	closed := map[uuid.UUID]bool{}
	for _, c := range s.traffic.ClosedConnections() {
		closed[c.ID] = true
		if !m.closed[c.ID] {
			take(s.describe(c, true), c.ID)
			delete(m.open, c.ID)
		}
	}
	m.closed = closed
}

func (s *session) keepRecording(ctx context.Context, stats *Stats) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for i := 1; ; i++ {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		s.record(stats)
		if i%24 == 0 { // every two minutes
			stats.Save()
		}
	}
}
