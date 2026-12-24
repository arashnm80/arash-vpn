//go:build !windows

package desktop

import "github.com/arashnm80/arash-vpn/internal/server"

func Run(s *server.Server) { <-s.Quit }
