package desktop

import (
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/arashnm80/arash-vpn/internal/platform"
)

var (
	topWindow     = user32.NewProc("GetTopWindow")
	nextWindow    = user32.NewProc("GetWindow")
	isVisible     = user32.NewProc("IsWindowVisible")
	isMinimized   = user32.NewProc("IsIconic")
	titleLength   = user32.NewProc("GetWindowTextLengthW")
	windowLong    = user32.NewProc("GetWindowLongW")
	showWindow    = user32.NewProc("ShowWindowAsync")
	setForeground = user32.NewProc("SetForegroundWindow")
	postMessage   = user32.NewProc("PostMessageW")
	doubleClick   = user32.NewProc("GetDoubleClickTime")
)

// uiWindows returns the app's open windows, the frontmost first.
func uiWindows() (list []uintptr) {
	var window uintptr
	for {
		window, _, _ = findWindow.Call(0, window, uintptr(unsafe.Pointer(windowClass)), uintptr(unsafe.Pointer(windowTitle)))
		if window == 0 {
			return list
		}
		list = append(list, window)
	}
}

func closeWindows(list []uintptr) {
	for _, window := range list {
		postMessage.Call(window, 0x10 /* WM_CLOSE */, 0, 0)
	}
}

// CloseOld closes windows that an earlier instance left behind.
func CloseOld() {
	closeWindows(uiWindows())
	for end := time.Now().Add(3 * time.Second); len(uiWindows()) > 0 && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
	}
}

// inFront tells whether no ordinary window is above this one. The active window
// would not do: after a click on the tray icon that is the taskbar.
func inFront(window uintptr) bool {
	const next, extendedStyle = 2, ^uintptr(19)
	const topmost, toolWindow, noActivate = 0x8, 0x80, 0x08000000
	w, _, _ := topWindow.Call(0)
	for range 10000 { // the order may change meanwhile
		if w == 0 {
			break
		}
		visible, _, _ := isVisible.Call(w)
		minimized, _, _ := isMinimized.Call(w)
		title, _, _ := titleLength.Call(w)
		style, _, _ := windowLong.Call(w, extendedStyle)
		var cloaked uint32 // for example on another virtual desktop
		windows.DwmGetWindowAttribute(windows.HWND(w), windows.DWMWA_CLOAKED, unsafe.Pointer(&cloaked), 4)
		usable := visible != 0 && minimized == 0 && cloaked == 0
		if w == window {
			return usable
		}
		if usable && title != 0 && style&(topmost|toolWindow|noActivate) == 0 {
			return false
		}
		w, _, _ = nextWindow.Call(w, next)
	}
	return false
}

// opening is held until a window that was asked for is there.
var opening sync.Mutex

// Show brings the app's window to the front, and opens it if there is none.
func Show(url string) error { return present(url, false) }

func present(url string, toggle bool) error {
	if !opening.TryLock() {
		return nil
	}
	defer opening.Unlock()
	list := uiWindows()
	if len(list) == 0 {
		if err := platform.OpenUI(url); err != nil {
			return err
		}
		for end := time.Now().Add(15 * time.Second); len(uiWindows()) == 0 && time.Now().Before(end); {
			time.Sleep(100 * time.Millisecond)
		}
		return nil
	}
	const minimize, restore = 6, 9
	window := list[0]
	closeWindows(list[1:])
	if toggle && inFront(window) {
		showWindow.Call(window, minimize)
		return nil
	}
	if minimized, _, _ := isMinimized.Call(window); minimized != 0 {
		showWindow.Call(window, restore)
	}
	setForeground.Call(window)
	return nil
}

// clicked returns what a click on the tray icon does: show the window, or
// minimize it if it is in front. A double click counts as one click.
func clicked(url string) func() {
	var last time.Time
	return func() {
		limit, _, _ := doubleClick.Call()
		if time.Since(last) < time.Duration(limit)*time.Millisecond {
			return
		}
		last = time.Now()
		go present(url, true)
	}
}
