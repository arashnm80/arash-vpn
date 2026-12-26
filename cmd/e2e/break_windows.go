package main

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows"
)

// freeze stops a process as sleep does: it does not notice the time passing.
func freeze(pid int, d time.Duration) error {
	const suspendResume = 0x0800
	h, err := windows.OpenProcess(suspendResume, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	ntdll := windows.NewLazySystemDLL("ntdll.dll")
	if r, _, _ := ntdll.NewProc("NtSuspendProcess").Call(uintptr(h)); r != 0 {
		return fmt.Errorf("suspend: %x", r)
	}
	time.Sleep(d)
	if r, _, _ := ntdll.NewProc("NtResumeProcess").Call(uintptr(h)); r != 0 {
		return fmt.Errorf("resume: %x", r)
	}
	return nil
}

func breakTunnel() error {
	_, err := command("powershell", "-NoProfile", "-Command", "Disable-NetAdapter -Name arash-vpn -Confirm:$false -ErrorAction Stop")
	return err
}

// loseNetwork takes the real adapter away for a while.
func loseNetwork(d time.Duration) (string, error) {
	return command("powershell", "-NoProfile", "-Command", fmt.Sprintf(`$ErrorActionPreference='Stop'
$r=Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Where-Object InterfaceAlias -ne 'arash-vpn' | Sort-Object RouteMetric | Select-Object -First 1
$a=$r.InterfaceAlias
Disable-NetAdapter -Name $a -Confirm:$false
Start-Sleep %d
Enable-NetAdapter -Name $a -Confirm:$false`, int(d.Seconds())))
}
