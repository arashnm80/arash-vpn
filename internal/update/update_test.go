package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setup(t *testing.T, tag, digest string) (*Updater, []*http.Client) {
	const body = "new version"
	if digest == "" {
		sum := sha256.Sum256([]byte(body))
		digest = "sha256:" + hex.EncodeToString(sum[:])
	}
	files := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("the token was sent to another host")
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(files.Close)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/latest", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(release{tag, []asset{{assetName, srv.URL + "/asset", int64(len(body)), digest}}})
	})
	mux.HandleFunc("/asset", func(w http.ResponseWriter, r *http.Request) {
		// "localhost" makes this a different host, as on GitHub.
		http.Redirect(w, r, strings.Replace(files.URL, "127.0.0.1", "localhost", 1), http.StatusFound)
	})
	exe := filepath.Join(t.TempDir(), "app.exe")
	os.WriteFile(exe, []byte("old version"), 0o755)
	return &Updater{url: srv.URL + "/latest", exe: exe, status: Status{Current: "v1.9.0"}}, []*http.Client{{}}
}

func content(path string) string { b, _ := os.ReadFile(path); return string(b) }

func TestInstallAndRollback(t *testing.T) {
	u, c := setup(t, "v1.10.0", "")
	if err := u.Check(context.Background(), c, ""); err != ErrNoRelease {
		t.Errorf("private repository without a token: %v", err)
	}
	if err := u.Check(context.Background(), c, "secret"); err != nil || u.Status().Latest != "v1.10.0" {
		t.Fatal(err, u.Status())
	}
	if err := u.Install(context.Background(), c, "secret"); err != nil {
		t.Fatal(err)
	}
	if content(u.exe) != "new version" || content(u.exe+".old") != "old version" {
		t.Error("files were not swapped")
	}
	if err := u.Rollback(); err != nil || content(u.exe) != "old version" {
		t.Error("rollback failed", err)
	}
}

func TestDamagedDownloadIsRefused(t *testing.T) {
	for _, digest := range []string{"sha256:" + strings.Repeat("0", 64), "none"} {
		u, c := setup(t, "v2.0.0", digest)
		if err := u.Install(context.Background(), c, "secret"); err == nil {
			t.Error("installed with digest", digest)
		}
		if content(u.exe) != "old version" || u.Status().Error == "" {
			t.Error("the app was touched, or the error is missing")
		}
		if _, err := os.Stat(u.exe + ".new"); err == nil {
			t.Error("the bad file was left behind")
		}
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		latest, current string
		want            bool
	}{{"v1.0.1", "v1.0.0", true}, {"v1.0.0", "v1.0.0", false}, {"v1.0.0", "v1.1.0", false}, {"v1.0.0", "93030e0", true}, {"nightly", "v1.0.0", false}} {
		if newer(c.latest, c.current) != c.want {
			t.Errorf("%+v", c)
		}
	}
}

func TestReleaseWithoutThisSystem(t *testing.T) {
	u, c := setup(t, "v2.0.0", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(release{"v2.0.0", []asset{{"other-system", "x", 1, "sha256:0"}}})
	}))
	defer srv.Close()
	u.url = srv.URL
	if err := u.Check(context.Background(), c, ""); err != nil || u.Status().Latest != "" {
		t.Error("an update without a file for this system was offered:", err, u.Status())
	}
}
