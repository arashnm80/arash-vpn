// Package fetch makes the app's own downloads.
package fetch

import (
	"net/http"
	"net/url"
	"time"

	"github.com/arashnm80/arash-vpn/internal/config"
)

// Clients returns the ways to reach the internet, in the order to try them:
// each proxy, then a direct connection.
func Clients(proxies []config.Proxy) []*http.Client {
	var out []*http.Client
	add := func(route func(*http.Request) (*url.URL, error)) {
		out = append(out, &http.Client{Transport: &http.Transport{
			Proxy: route, TLSHandshakeTimeout: 10 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second, DisableKeepAlives: true,
		}})
	}
	for _, p := range proxies {
		add(http.ProxyURL(p.URL()))
	}
	add(http.ProxyFromEnvironment)
	return out
}
