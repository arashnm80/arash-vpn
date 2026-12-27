// Package desktop is the notification-area icon.
package desktop

import (
	_ "embed"
	"runtime"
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
func Run(s *server.Server, show bool) {
	defer func() {
		if s.Restarting() == nil {
			closeWindows(uiWindows())
		}
	}()
	if show {
		go Show(s.URL())
	}
	go func() {
		icons := windowIcons{}
		for {
			select {
			case <-s.Quit:
				return
			case <-time.After(time.Second):
				icons.update()
			}
		}
	}()
	// Right after signing in, the taskbar may take a while to accept icons.
	// The library would give up at the first refusal.
	for !trayReady() {
		select {
		case <-s.Quit:
			return
		case <-time.After(time.Second):
		}
	}
	ended := make(chan struct{})
	go func() {
		runtime.LockOSThread() // its window belongs to one thread
		tray(s)
		close(ended)
	}()
	<-s.Quit
	systray.Quit()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
	}
}

func tray(s *server.Server) {
	systray.Run(func() {
		systray.SetIcon(iconOff)
		systray.SetTooltip("Arash VPN: off")
		s.Engine.Logs.Add("info", "The tray icon is there")
		open := func() { go Show(s.URL()) }
		systray.SetOnTapped(clicked(s.URL()))
		show := systray.AddMenuItem("Open", "")
		toggle := systray.AddMenuItem("Connect", "")
		allow := systray.AddMenuItem("Stop blocking traffic", "")
		allow.Hide()
		systray.AddSeparator()
		update := systray.AddMenuItem("Update", "")
		update.Hide()
		quit := systray.AddMenuItem("Quit", "")
		go func() {
			last, offered, blocking := engine.StatusOff, "", false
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
				case <-allow.ClickedCh:
					go func() {
						if s.AllowTraffic() != nil {
							open() // the window shows what went wrong
						}
					}()
				case <-quit.ClickedCh:
					go func() { // the question must not hold up the icon
						if !s.Blocking() || platform.Confirm("Traffic stays blocked after you quit, until Arash VPN connects again.\n\nTo use the internet without it, press Cancel and choose \"Stop blocking traffic\" first.") {
							s.UserQuit()
						}
					}()
				case <-s.Quit:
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
				now, block := s.Engine.State().Status, s.Blocking()
				if block != blocking {
					if block {
						allow.Show()
					} else {
						allow.Hide()
					}
				}
				if now != last || block != blocking {
					last, blocking = now, block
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
					tip := "Arash VPN: " + now
					if block && now != engine.StatusOn {
						tip += ", traffic is blocked"
					}
					systray.SetTooltip(tip)
				}
			}
		}()
	}, nil)
}
