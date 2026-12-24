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

func geoURL(tag string) string {
	repo := "sing-geosite"
	if strings.HasPrefix(tag, "geoip-") {
		repo = "sing-geoip"
	}
	return "https://raw.githubusercontent.com/SagerNet/" + repo + "/rule-set/" + url.PathEscape(tag) + ".srs"
}

func (g *geoStore) ensure(ctx context.Context, tags []string, proxies []config.Proxy, logs *LogBuffer) error {
	for _, tag := range tags {
		info, statErr := os.Stat(g.path(tag))
		if statErr == nil && time.Since(info.ModTime()) < geoMaxAge {
			continue
		}
		err := g.download(ctx, tag, proxies)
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
	routes := make([]func(*http.Request) (*url.URL, error), 0, len(proxies)+1)
	for _, p := range proxies {
		routes = append(routes, http.ProxyURL(p.URL()))
	}
	routes = append(routes, http.ProxyFromEnvironment)
	var last error
	for _, route := range routes {
		tr := &http.Transport{Proxy: route, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second, DisableKeepAlives: true}
		last = g.fetch(ctx, &http.Client{Transport: tr, Timeout: 30 * time.Second}, tag)
		if last == nil || errors.Is(last, errNoSuchList) || ctx.Err() != nil {
			return last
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
	tmp := g.path(tag) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, g.path(tag))
}
