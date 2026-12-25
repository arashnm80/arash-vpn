// Package desktop is the notification-area icon.
package desktop

import (
	_ "embed"
	"time"

	"fyne.io/systray"
	"github.com/arashnm80/arash-vpn/internal/engine"
	"github.com/arashnm80/arash-vpn/internal/platform"
	"github.com/arashnm80/arash-vpn/internal/server"
)

//go:embed on.ico
var iconOn []byte

//go:embed off.ico
var iconOff []byte

// Run shows the tray icon and blocks until the user quits.
func Run(s *server.Server) {
	systray.Run(func() {
		systray.SetIcon(iconOff)
		systray.SetTooltip("Arash VPN: off")
		open := func() { platform.OpenUI(s.URL()) }
		systray.SetOnTapped(open)
		show := systray.AddMenuItem("Open", "")
		toggle := systray.AddMenuItem("Connect", "")
		systray.AddSeparator()
		update := systray.AddMenuItem("Update", "")
		update.Hide()
		quit := systray.AddMenuItem("Quit", "")
		go func() {
			last, offered := engine.StatusOff, ""
			tick := time.NewTicker(time.Second)
			defer tick.Stop()
			for {
				select {
				case <-show.ClickedCh:
					open()
				case <-toggle.ClickedCh:
					if last == engine.StatusOff {
						go func() {
							if s.Connect() != nil {
								open() // the window shows what went wrong
							}
						}()
					} else {
						go s.Disconnect()
					}
				case <-update.ClickedCh:
					go func() {
						if s.InstallUpdate() != nil {
							open() // the window shows what went wrong
						}
					}()
				case <-quit.ClickedCh:
					s.RequestQuit()
				case <-s.Quit:
					systray.Quit()
					return
				case <-tick.C:
				}
				if latest := s.Update.Status().Latest; latest != offered {
					offered = latest
					if latest == "" {
						update.Hide()
					} else {
						update.SetTitle("Update to " + latest)
						update.Show()
					}
				}
				if now := s.Engine.State().Status; now != last {
					last = now
					switch now {
					case engine.StatusOn:
						systray.SetIcon(iconOn)
						toggle.SetTitle("Disconnect")
					case engine.StatusConnecting:
						toggle.SetTitle("Cancel")
					default:
						systray.SetIcon(iconOff)
						toggle.SetTitle("Connect")
					}
					systray.SetTooltip("Arash VPN: " + now)
				}
			}
		}()
	}, nil)
}
