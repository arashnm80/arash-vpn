//go:build !windows

package desktop

import (
	"github.com/arashnm80/arash-vpn/internal/platform"
	"github.com/arashnm80/arash-vpn/internal/server"
)

func Run(s *server.Server, show bool) {
	if show {
		platform.OpenUI(s.URL())
	}
	<-s.Quit
}

func Show(url string) error { return platform.OpenUI(url) }

func CloseOld() {}
