package platform

import (
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var getExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

const tcpTableOwnerPidListener = 3

type tcp4Row struct{ State, LocalAddr, LocalPort, RemoteAddr, RemotePort, PID uint32 }

type tcp6Row struct {
	LocalAddr  [16]byte
	LocalScope uint32
	LocalPort  uint32
	RemoteAddr [16]byte
	RemoteScop uint32
	RemotePort uint32
	State      uint32
	PID        uint32
}

func listenerTable(family uint32) ([]byte, error) {
	size := uint32(16 << 10)
	for range 5 {
		buf := make([]byte, size)
		code, _, _ := getExtendedTCPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)),
			0, uintptr(family), tcpTableOwnerPidListener, 0)
		switch windows.Errno(code) {
		case 0:
			return buf, nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 4 << 10
		default:
			return nil, windows.Errno(code)
		}
	}
	return nil, windows.ERROR_INSUFFICIENT_BUFFER
}

// ListenerPath returns the executable that listens on a local TCP port.
func ListenerPath(port int) (string, error) {
	match := func(raw uint32) bool { return int(raw&0xff)<<8|int(raw>>8&0xff) == port }
	var pid uint32
	if buf, err := listenerTable(windows.AF_INET); err != nil {
		return "", err
	} else {
		n := *(*uint32)(unsafe.Pointer(&buf[0]))
		for _, r := range unsafe.Slice((*tcp4Row)(unsafe.Pointer(&buf[4])), n) {
			if match(r.LocalPort) {
				pid = r.PID
			}
		}
	}
	if pid == 0 {
		if buf, err := listenerTable(windows.AF_INET6); err == nil {
			n := *(*uint32)(unsafe.Pointer(&buf[0]))
			for _, r := range unsafe.Slice((*tcp6Row)(unsafe.Pointer(&buf[4])), n) {
				if match(r.LocalPort) {
					pid = r.PID
				}
			}
		}
	}
	if pid == 0 {
		return "", errors.New("no program is listening on that port")
	}
	return processPath(pid)
}

func processPath(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}

// Processes lists the distinct programs that are running.
func Processes() ([]Process, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	seen := map[string]bool{}
	out := []Process{}
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		path, pathErr := processPath(entry.ProcessID)
		if pathErr != nil || seen[strings.ToLower(path)] {
			continue
		}
		seen[strings.ToLower(path)] = true
		out = append(out, Process{Name: filepath.Base(path), Path: path})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

const taskName = "Arash VPN"

func schtasks(args ...string) ([]byte, error) {
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "schtasks.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.CombinedOutput()
}

func AutostartSupported() bool { return true }

func AutostartEnabled() bool {
	_, err := schtasks("/Query", "/TN", taskName)
	return err == nil
}

// SetAutostart uses a scheduled task, the only way to start an elevated
// program at sign-in without a UAC prompt.
func SetAutostart(on bool) error {
	if !on {
		if !AutostartEnabled() {
			return nil
		}
		if out, err := schtasks("/Delete", "/TN", taskName, "/F"); err != nil {
			return fmt.Errorf("remove the sign-in task: %s", strings.TrimSpace(string(out)))
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	u, err := user.Current()
	if err != nil {
		return err
	}
	// Written as XML because tasks made from plain flags do not run on
	// battery power and are stopped after three days.
	task := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>` + escape(u.Username) + `</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>` + escape(u.Uid) + `</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>` + escape(exe) + `</Command><Arguments>--minimized</Arguments></Exec></Actions>
</Task>`
	file, err := os.CreateTemp("", "arash-vpn-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	raw := []byte{0xff, 0xfe}
	for _, c := range utf16.Encode([]rune(task)) {
		raw = append(raw, byte(c), byte(c>>8))
	}
	_, err = file.Write(raw)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if out, err := schtasks("/Create", "/TN", taskName, "/XML", file.Name(), "/F"); err != nil {
		return fmt.Errorf("create the sign-in task: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func escape(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// OpenUI shows the control window. Edge ships with Windows and can show a page
// without browser chrome, so the app does not need its own web engine.
func OpenUI(url string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe`, registry.QUERY_VALUE)
	if err == nil {
		edge, _, err := k.GetStringValue("")
		k.Close()
		if err == nil {
			cmd := exec.Command(strings.Trim(edge, `"`), "--app="+url, "--window-size=1120,800")
			if cmd.Start() == nil {
				return cmd.Process.Release()
			}
		}
	}
	return exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "rundll32.exe"), "url.dll,FileProtocolHandler", url).Start()
}

// SystemProxy returns the proxy set in Windows, or "". Apps that follow it
// connect to that proxy themselves, so rules never see where they are going.
func SystemProxy() string {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	if on, _, err := k.GetIntegerValue("ProxyEnable"); err == nil && on != 0 {
		server, _, _ := k.GetStringValue("ProxyServer")
		return server
	}
	script, _, _ := k.GetStringValue("AutoConfigURL")
	return script
}

// TrimMemory gives memory back that this process does not use right now.
func TrimMemory() {
	windows.SetProcessWorkingSetSizeEx(windows.CurrentProcess(), ^uintptr(0), ^uintptr(0), 0)
}

func Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func ShowError(text string) { messageBox(text, windows.MB_ICONERROR) }
func ShowInfo(text string)  { messageBox(text, windows.MB_ICONINFORMATION) }

// Confirm asks with an OK and a Cancel button.
func Confirm(text string) bool {
	const ok = 1
	return messageBox(text, windows.MB_ICONWARNING|windows.MB_OKCANCEL|windows.MB_SETFOREGROUND) == ok
}

func messageBox(text string, style uint32) int32 {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString("Arash VPN")
	button, _ := windows.MessageBox(0, t, c, style)
	return button
}
