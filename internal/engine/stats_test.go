package engine

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func TestStats(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	open := func() *Stats {
		s := &Stats{dir: dir, now: func() time.Time { return now }}
		s.turn()
		s.Enable(true)
		return s
	}
	s := open()
	s.add(Usage{App: "a", Site: "x.com", Rule: "r", Route: "P", Action: "proxy", Upload: 1, Download: 10, Count: 1})
	s.add(Usage{App: "a", Site: "y.com", Rule: "r", Route: "Direct", Action: "direct", Download: 5, Count: 1})
	now = now.AddDate(0, 0, 1)
	s.add(Usage{App: "b", Site: "x.com", Rule: "r", Route: "P", Action: "proxy", Download: 100, Count: 2})
	s.Save()
	s = open() // totals of the same day go on after a restart
	s.add(Usage{App: "b", Site: "x.com", Rule: "r", Route: "P", Action: "proxy", Download: 100})
	if got := s.Report(1, "app", nil); len(got) != 1 || got[0].Name != "b" || got[0].Download != 200 || got[0].Count != 2 {
		t.Error("today:", got)
	}
	if got := s.Report(7, "site", nil); len(got) != 2 || got[0].Name != "x.com" || got[0].Download != 210 || got[0].Upload != 1 {
		t.Error("by site:", got)
	}
	if got := s.Report(7, "site", map[string]string{"app": "a", "route": "Direct"}); len(got) != 1 || got[0].Name != "y.com" {
		t.Error("filtered:", got)
	}
	if got := s.Report(7, "day", nil); len(got) != 2 {
		t.Error("by day:", got)
	}
	for i := range 2 * statsRows {
		s.add(Usage{App: "c", Site: fmt.Sprint(i), Download: 1})
	}
	if len(s.rows) > statsRows+1 {
		t.Error("no limit:", len(s.rows))
	}
	if got := s.Report(1, "app", map[string]string{"app": "c"}); got[0].Download != 2*statsRows {
		t.Error("traffic beyond the limit was lost:", got)
	}
	now = now.AddDate(0, 0, statsDays)
	s.Enable(false)
	s.add(Usage{App: "d", Download: 1})
	if got := s.Report(statsDays, "app", nil); len(got) != 0 {
		t.Error("old or unwanted:", got)
	}
	if files, _ := os.ReadDir(dir); len(files) != 0 {
		t.Error("old files stay:", files)
	}
}

func TestSiteOf(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"rr3.googlevideo.com", ""}: "googlevideo.com", {"www.example.co.uk", ""}: "example.co.uk",
		{"", "1.2.3.4:443"}: "1.2.3.4", {"localhost", ""}: "localhost",
	} {
		if got := siteOf(in[0], in[1]); got != want {
			t.Error(in, got)
		}
	}
}
