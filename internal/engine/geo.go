package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/arashnm80/arash-vpn/internal/config"
	"github.com/arashnm80/arash-vpn/internal/fetch"
)

const (
	geoMaxAge  = 7 * 24 * time.Hour
	geoMaxSize = 32 << 20
)

var errNoSuchList = errors.New("no such list")

// geoStore downloads country and site lists on first use and keeps them on
// disk. A stale list is still used when it cannot be refreshed.
type geoStore struct{ dir string }

func (g *geoStore) path(tag string) string { return filepath.Join(g.dir, tag+".srs") }

var errBusy = errors.New("the server is busy")

func geoURL(tag string) string {
	repo := "sing-geosite"
	if strings.HasPrefix(tag, "geoip-") {
		repo = "sing-geoip"
	}
	return "https://raw.githubusercontent.com/SagerNet/" + repo + "/rule-set/" + url.PathEscape(tag) + ".srs"
}

func (g *geoStore) intact(tag string) bool {
	f, err := os.Open(g.path(tag))
	if err != nil {
		return false
	}
	defer f.Close()
	var head [3]byte
	_, err = io.ReadFull(f, head[:])
	return err == nil && string(head[:]) == "SRS"
}

func (g *geoStore) ensure(ctx context.Context, tags []string, proxies []config.Proxy, logs *LogBuffer) error {
	// A list that is only old must not hold up the connection for long.
	refresh, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for _, tag := range tags {
		info, statErr := os.Stat(g.path(tag))
		if statErr == nil && !g.intact(tag) {
			statErr = os.ErrNotExist // damaged, so get it again
		}
		if statErr == nil && time.Since(info.ModTime()) < geoMaxAge {
			continue
		}
		limit := ctx
		if statErr == nil {
			limit = refresh
		}
		err := g.download(limit, tag, proxies)
		switch {
		case err == nil:
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, errNoSuchList):
			return fmt.Errorf("there is no list called %q", strings.Replace(tag, "-", ":", 1))
		case statErr == nil:
			logs.Add("warn", fmt.Sprintf("Using the older copy of %s, as refreshing it failed: %v", tag, err))
		default:
			return fmt.Errorf("download the list %s: %w", tag, err)
		}
	}
	return nil
}

// download tries each proxy first, then a direct connection.
func (g *geoStore) download(ctx context.Context, tag string, proxies []config.Proxy) error {
	var last error
	for try := range 3 { // GitHub is sometimes busy for a moment
		if try > 0 {
			select {
			case <-ctx.Done():
				return last
			case <-time.After(2 * time.Second):
			}
		}
		for _, client := range fetch.Clients(proxies) {
			client.Timeout = 30 * time.Second
			last = g.fetch(ctx, client, tag)
			if last == nil || errors.Is(last, errNoSuchList) || ctx.Err() != nil {
				return last
			}
		}
		if !errors.Is(last, errBusy) {
			break
		}
	}
	return last
}

func (g *geoStore) fetch(ctx context.Context, client *http.Client, tag string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, geoURL(tag), nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errNoSuchList
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return fmt.Errorf("%w (%s)", errBusy, resp.Status)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the server answered %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, geoMaxSize))
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(data, []byte("SRS")) {
		return errors.New("the download is not a rule list")
	}
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		return err
	}
	return config.WriteFile(g.path(tag), data)
}
