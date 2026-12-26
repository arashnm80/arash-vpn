// Package platform contains the operating-system specific parts. The tray
// icon, the kill switch and starting at sign-in only exist on Windows.
package platform

type Process struct {
	Name string `json:"name"`
	Path string `json:"path"`
}
