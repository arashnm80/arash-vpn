// Package update replaces the running executable with the latest GitHub release.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/semver"
)

const (
	latestURL = "https://api.github.com/repos/arashnm80/arash-vpn/releases/latest"
	maxSize   = 200 << 20
)

var assetName = assetFor(runtime.GOOS, runtime.GOARCH)

// assetFor names the file of a release for one kind of computer. The first
// name is older than the others.
func assetFor(system, arch string) string {
	switch {
	case system == "windows" && arch == "amd64":
		return "arash-vpn.exe"
	case system == "windows":
		return "arash-vpn-windows-" + arch + ".exe"
	case system == "darwin":
		return "arash-vpn-macos-" + arch
	}
	return "arash-vpn-" + system + "-" + arch
}

var ErrNoRelease = errors.New("no release is visible. If the GitHub repository is private, enter an access token first")

type Status struct {
	Current  string `json:"current"`
	Latest   string `json:"latest,omitempty"` // set when it is newer than Current
	Busy     bool   `json:"busy"`
	Progress int    `json:"progress"` // percent
	Error    string `json:"error,omitempty"`
}

type release struct {
	Tag    string  `json:"tag_name"`
	Assets []asset `json:"assets"`
}

type asset struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
}

type Updater struct {
	url string // of the latest release
	exe string

	op     sync.Mutex // one check or installation at a time
	mu     sync.Mutex // guards status
	status Status
}

func New(version string) *Updater {
	exe, _ := os.Executable()
	return &Updater{url: latestURL, exe: exe, status: Status{Current: version}}
}

func (u *Updater) Status() Status {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.status
}

func (u *Updater) set(change func(*Status)) {
	u.mu.Lock()
	defer u.mu.Unlock()
	change(&u.status)
}

// newer treats builds without a version number as older than any release.
func newer(latest, current string) bool {
	return semver.IsValid(latest) && semver.Compare(latest, current) > 0
}

func get(ctx context.Context, c *http.Client, url, token, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "arash-vpn")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token) // dropped by net/http when redirected to another host
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp, nil
	case http.StatusNotFound:
		err = ErrNoRelease
	case http.StatusUnauthorized:
		err = errors.New("GitHub rejected the access token")
	default:
		err = fmt.Errorf("GitHub answered %s", resp.Status)
	}
	resp.Body.Close()
	return nil, err
}

func (u *Updater) latest(ctx context.Context, clients []*http.Client, token string) (release, error) {
	var last error
	for _, c := range clients {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		resp, err := get(ctx, c, u.url, token, "application/vnd.github+json")
		var r release
		if err == nil {
			err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r)
			resp.Body.Close()
		}
		cancel()
		if err == nil || errors.Is(err, ErrNoRelease) {
			return r, err
		}
		last = err
	}
	return release{}, last
}

// file finds the file for this computer. Those for some systems are added to
// a release later than others.
func (r release) file() (asset, bool) {
	for _, a := range r.Assets {
		if a.Name == assetName {
			return a, true
		}
	}
	return asset{}, false
}

// Check looks for a newer release.
func (u *Updater) Check(ctx context.Context, clients []*http.Client, token string) error {
	u.op.Lock()
	defer u.op.Unlock()
	_, err := u.check(ctx, clients, token)
	return err
}

func (u *Updater) check(ctx context.Context, clients []*http.Client, token string) (release, error) {
	r, err := u.latest(ctx, clients, token)
	if err != nil {
		return r, err
	}
	u.set(func(s *Status) {
		s.Latest, s.Error = "", ""
		if _, ok := r.file(); ok && newer(r.Tag, s.Current) {
			s.Latest = r.Tag
		}
	})
	return r, nil
}

// Install downloads the latest release and puts it in place of this
// executable. The caller restarts the app.
func (u *Updater) Install(ctx context.Context, clients []*http.Client, token string) (err error) {
	if !u.op.TryLock() {
		return errors.New("an update check is already running")
	}
	defer u.op.Unlock()
	u.set(func(s *Status) { s.Busy, s.Progress, s.Error = true, 0, "" })
	defer func() {
		u.set(func(s *Status) {
			s.Busy = false
			if err != nil {
				s.Error = err.Error()
			}
		})
	}()
	r, err := u.check(ctx, clients, token)
	if err != nil {
		return err
	}
	if u.Status().Latest == "" {
		return errors.New("this is already the latest version")
	}
	a, _ := r.file()
	digest, ok := strings.CutPrefix(a.Digest, "sha256:")
	if a.URL == "" || !ok || a.Size <= 0 || a.Size > maxSize {
		return fmt.Errorf("release %s has no usable %s", r.Tag, assetName)
	}
	fresh := u.exe + ".new"
	defer os.Remove(fresh) // gone already if the swap worked
	for _, c := range clients {
		if err = u.download(ctx, c, a, token, digest, fresh); err == nil || ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("download %s: %w", r.Tag, err)
	}
	return u.swap(fresh)
}

func (u *Updater) download(ctx context.Context, c *http.Client, a asset, token, digest, path string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	// Slow links are fine; one that delivers nothing is given up.
	stalled := time.AfterFunc(45*time.Second, cancel)
	defer stalled.Stop()
	resp, err := get(ctx, c, a.URL, token, "application/octet-stream")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	hash := sha256.New()
	var done int64
	n, err := io.Copy(io.MultiWriter(f, hash, writerFunc(func(p []byte) {
		stalled.Reset(45 * time.Second)
		done += int64(len(p))
		u.set(func(s *Status) { s.Progress = int(min(done*100/a.Size, 100)) })
	})), io.LimitReader(resp.Body, a.Size+1))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if n != a.Size || hex.EncodeToString(hash.Sum(nil)) != digest {
		return errors.New("the file is damaged, so it was not installed")
	}
	return nil
}

type writerFunc func([]byte)

func (f writerFunc) Write(p []byte) (int, error) { f(p); return len(p), nil }

// swap works on a running executable: Windows lets it be renamed, though not
// overwritten or deleted.
func (u *Updater) swap(fresh string) error {
	old := u.exe + ".old"
	os.Remove(old)
	if err := os.Rename(u.exe, old); err != nil {
		return fmt.Errorf("replace the app: %w", err)
	}
	if err := os.Rename(fresh, u.exe); err != nil {
		return errors.Join(fmt.Errorf("replace the app: %w", err), os.Rename(old, u.exe))
	}
	return nil
}

// Rollback puts the previous executable back.
func (u *Updater) Rollback() error {
	os.Remove(u.exe)
	return os.Rename(u.exe+".old", u.exe)
}

// Exe is the path of the app, which after Install is the new version.
func (u *Updater) Exe() string { return u.exe }

// Cleanup deletes the previous version once its process has ended.
func (u *Updater) Cleanup() {
	for range 20 {
		if err := os.Remove(u.exe + ".old"); err == nil || errors.Is(err, os.ErrNotExist) {
			return
		}
		time.Sleep(time.Second)
	}
}
