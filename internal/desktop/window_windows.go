package desktop

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32       = windows.NewLazySystemDLL("user32.dll")
	findWindow   = user32.NewProc("FindWindowExW")
	sendMessage  = user32.NewProc("SendMessageTimeoutW")
	loadImage    = user32.NewProc("LoadImageW")
	windowDPI    = user32.NewProc("GetDpiForWindow")
	windowClass  = windows.StringToUTF16Ptr("Chrome_WidgetWin_1")
	windowTitle  = windows.StringToUTF16Ptr("Arash VPN")
	iconResource = windows.StringToUTF16Ptr("APP")
)

// windowIcons gives the app's window a sharp icon in the taskbar. Edge only
// has the page's own small one, which Windows would enlarge.
type windowIcons map[uintptr]uintptr // by size; they must exist as long as the window

func (w windowIcons) load(size uintptr) uintptr {
	if w[size] == 0 {
		var self windows.Handle
		windows.GetModuleHandleEx(0, nil, &self)
		w[size], _, _ = loadImage.Call(uintptr(self), uintptr(unsafe.Pointer(iconResource)), 1, size, size, 0)
	}
	return w[size]
}

// update looks after windows that are new, or whose icon Edge has replaced.
func (w windowIcons) update() {
	const getIcon, setIcon = 0x7f, 0x80
	send := func(window, message, kind, icon uintptr) (result uintptr) {
		sendMessage.Call(window, message, kind, icon, 2 /* not if it hangs */, 200, uintptr(unsafe.Pointer(&result)))
		return result
	}
	var window uintptr
	for {
		window, _, _ = findWindow.Call(0, window, uintptr(unsafe.Pointer(windowClass)), uintptr(unsafe.Pointer(windowTitle)))
		if window == 0 {
			return
		}
		dpi, _, _ := windowDPI.Call(window)
		if dpi == 0 {
			dpi = 96
		}
		// The taskbar shows 24 pixels at the usual scale; twice that shrinks well.
		for kind, size := range []uintptr{16 * dpi / 96, 48 * dpi / 96} {
			if icon := w.load(size); icon != 0 && send(window, getIcon, uintptr(kind), 0) != icon {
				send(window, setIcon, uintptr(kind), icon)
			}
		}
	}
}
