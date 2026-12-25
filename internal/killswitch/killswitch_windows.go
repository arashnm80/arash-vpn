package killswitch

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"github.com/sagernet/sing/common/windnsapi"
	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The identifiers are fixed so that any version of this program, and
// unblock.ps1, can find and remove what another one added.
var (
	providerID = wf.ProviderID(guid(0x5f0c1001))
	sublayerID = wf.SublayerID(guid(0x5f0c1002))
)

const (
	firstRule = 0x5f0c2000
	maxRules  = 256 // of one set; there are two, see Enable

	ifTypeVirtual = 53 // IF_TYPE_PROP_VIRTUAL, which Wintun adapters have

	errFilterNotFound   = windows.Errno(0x80320003)
	errProviderNotFound = windows.Errno(0x80320005)
	errSublayerNotFound = windows.Errno(0x80320007)
	errAlreadyExists    = windows.Errno(0x80320009)

	dnsPolicy = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	dnsRule   = dnsPolicy + `\{5f0c1003-6d1e-4c8b-9b57-3a1d5e7c40aa}`
	maxNames  = 50 // the limit of one policy rule
)

func guid(first uint32) windows.GUID {
	return windows.GUID{Data1: first, Data2: 0x6d1e, Data3: 0x4c8b, Data4: [8]byte{0x9b, 0x57, 0x3a, 0x1d, 0x5e, 0x7c, 0x40, 0xaa}}
}

func Supported() bool { return true }

func open() (*wf.Session, error) {
	s, err := wf.New(&wf.Options{Name: "Arash VPN"})
	if err != nil {
		return nil, fmt.Errorf("open the Windows filtering platform: %w", err)
	}
	return s, nil
}

// Active reports whether traffic is being blocked, by this or an earlier run.
func Active() bool {
	s, err := open()
	if err != nil {
		return false
	}
	defer s.Close()
	list, err := s.Sublayers(providerID)
	if err != nil {
		return false
	}
	for _, l := range list {
		if l.ID == sublayerID {
			return true
		}
	}
	return false
}

// Weights: the heaviest matching rule decides.
const (
	weightBlock  = 1
	weightLAN    = 6
	weightDNS    = 8 // a home router answers DNS, and would pass the names on
	weightPermit = 10
)

var lan = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// rules returns the filters. appIDs are the names Windows gives executables.
func rules(o Options, appIDs []string) []*wf.Rule {
	var out []*wf.Rule
	add := func(layer wf.LayerID, name string, weight uint64, action wf.Action, boot bool, match ...*wf.Match) {
		r := wf.Rule{
			Name: "Arash VPN: " + name, Layer: layer, Sublayer: sublayerID, Provider: providerID,
			Weight: weight, Action: action, Conditions: match,
			// A block must not be undone by a rule of another program.
			HardAction: action == wf.ActionBlock,
		}
		// Windows drops boot-time filters once its filtering service runs and
		// the persistent ones take over, so what is needed that early exists twice.
		persistent := r
		persistent.Persistent = true
		out = append(out, &persistent)
		if boot {
			r.BootTime = true
			out = append(out, &r)
		}
	}
	is := func(f wf.FieldID, v any) *wf.Match { return &wf.Match{Field: f, Op: wf.MatchTypeEqual, Value: v} }

	for _, l := range []struct {
		id       wf.LayerID
		v6, recv bool
	}{
		{wf.LayerALEAuthConnectV4, false, false}, {wf.LayerALEAuthConnectV6, true, false},
		// Answers to a connection that came in are not checked as outgoing.
		{wf.LayerALEAuthRecvAcceptV4, false, true}, {wf.LayerALEAuthRecvAcceptV6, true, true},
	} {
		permit := func(name string, boot bool, match ...*wf.Match) {
			add(l.id, name, weightPermit, wf.ActionPermit, boot, match...)
		}
		permit("this computer", true, &wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback})
		for _, id := range appIDs {
			permit("allowed program", false, is(wf.FieldALEAppID, id))
		}
		for _, p := range o.Tunnel {
			if p.Addr().Is6() == l.v6 {
				// By address and kind of adapter: the adapter's own ID changes
				// on every connection, and could later belong to another one.
				permit("tunnel", false, is(wf.FieldIPLocalAddress, p.Masked()), is(wf.FieldInterfaceType, uint32(ifTypeVirtual)))
			}
		}
		if l.v6 {
			permit("DHCPv6", true, is(wf.FieldIPProtocol, wf.IPProtoUDP), is(wf.FieldIPLocalPort, uint16(546)), is(wf.FieldIPRemotePort, uint16(547)))
			types := []uint16{133, 135, 136} // router and neighbour solicitation, neighbour advertisement
			if l.recv {
				types = []uint16{134, 135, 136, 137}
			}
			for _, t := range types {
				// For ICMP the port fields hold the type and the code.
				permit("IPv6 neighbour discovery", true, is(wf.FieldIPProtocol, wf.IPProtoICMPV6), is(wf.FieldIPLocalPort, t), is(wf.FieldIPRemotePort, uint16(0)))
			}
		} else {
			permit("DHCP", true, is(wf.FieldIPProtocol, wf.IPProtoUDP), is(wf.FieldIPLocalPort, uint16(68)), is(wf.FieldIPRemotePort, uint16(67)))
		}
		if o.LAN {
			if !l.recv {
				for _, port := range []uint16{53, 853} {
					add(l.id, "DNS", weightDNS, wf.ActionBlock, false, is(wf.FieldIPRemotePort, port))
				}
			}
			for _, p := range lan {
				if p.Addr().Is6() == l.v6 {
					add(l.id, "local network", weightLAN, wf.ActionPermit, false, is(wf.FieldIPRemoteAddress, p))
				}
			}
		}
		add(l.id, "everything else", weightBlock, wf.ActionBlock, true)
	}
	return out
}

// Enable blocks everything that o does not allow. It replaces earlier filters
// in one step, so there is no moment without protection.
func Enable(o Options) error {
	var ids []string
	seen := map[string]bool{}
	apps := slices.Clone(o.Apps)
	for _, path := range o.Apps {
		// Windows checks a program by the path it was started with, which can
		// be a short (8.3) or linked one.
		if real, err := filepath.EvalSymlinks(path); err == nil && real != path {
			apps = append(apps, real)
		}
	}
	for _, path := range apps {
		id, err := wf.AppID(path)
		if errors.Is(err, os.ErrNotExist) {
			continue // for example a proxy program that was removed
		}
		if err != nil {
			return fmt.Errorf("allow %s: %w", path, err)
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	list := rules(o, ids)
	if len(list) > maxRules {
		return errors.New("too many programs to allow")
	}
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	tx, err := s.BeginTransaction()
	if err != nil {
		return fmt.Errorf("change the traffic filters: %w", err)
	}
	defer tx.Abort()
	if err := s.AddProvider(&wf.Provider{ID: providerID, Name: "Arash VPN", Persistent: true}); err != nil && !errors.Is(err, errAlreadyExists) {
		return fmt.Errorf("register the traffic filters: %w", err)
	}
	if err := s.AddSublayer(&wf.Sublayer{ID: sublayerID, Name: "Arash VPN: block traffic outside the tunnel", Provider: providerID, Persistent: true, Weight: 0xffff}); err != nil && !errors.Is(err, errAlreadyExists) {
		return fmt.Errorf("register the traffic filters: %w", err)
	}
	first, err := deleteRules(s)
	if err != nil {
		return err
	}
	// Windows loses a boot-time filter that is replaced by one with the same
	// identifier, so the new filters take the set that was not in use.
	set := uint32(firstRule)
	if first {
		set += maxRules
	}
	for i, r := range list {
		r.ID = wf.RuleID(guid(set + uint32(i)))
		if err := s.AddRule(r); err != nil {
			return fmt.Errorf("add the filter %q: %w", r.Name, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("change the traffic filters: %w", err)
	}
	return nil
}

// deleteRules also reports whether the first of the two sets was in use.
func deleteRules(s *wf.Session) (first bool, err error) {
	for i := range uint32(2 * maxRules) {
		err := s.DeleteRule(wf.RuleID(guid(firstRule + i)))
		if err != nil && !errors.Is(err, errFilterNotFound) {
			return false, fmt.Errorf("remove a traffic filter: %w", err)
		}
		first = first || err == nil && i < maxRules
	}
	return first, nil
}

// Disable removes everything Enable added. It does nothing if there is nothing.
func Disable() error {
	namesErr := SetNames(nil)
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	tx, err := s.BeginTransaction()
	if err != nil {
		return fmt.Errorf("change the traffic filters: %w", err)
	}
	defer tx.Abort()
	if _, err := deleteRules(s); err != nil {
		return err
	}
	if err := s.DeleteSublayer(sublayerID); err != nil && !errors.Is(err, errSublayerNotFound) {
		return fmt.Errorf("remove the traffic filters: %w", err)
	}
	if err := s.DeleteProvider(providerID); err != nil && !errors.Is(err, errProviderNotFound) {
		return fmt.Errorf("remove the traffic filters: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("change the traffic filters: %w", err)
	}
	return namesErr
}

// SetNames makes Windows send lookups of these names to the Resolver.
func SetNames(names []string) error {
	if len(names) > maxNames {
		return fmt.Errorf("at most %d server names can be used while traffic is blocked", maxNames)
	}
	if len(names) == 0 {
		err := registry.DeleteKey(registry.LOCAL_MACHINE, dnsRule)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("remove the DNS rule: %w", err)
		}
	} else {
		k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, dnsRule, registry.SET_VALUE|registry.QUERY_VALUE)
		if err != nil {
			return fmt.Errorf("add the DNS rule: %w", err)
		}
		defer k.Close()
		if old, _, err := k.GetStringsValue("Name"); err == nil && strings.Join(old, " ") == strings.Join(names, " ") {
			return nil
		}
		if err := errors.Join(
			k.SetDWordValue("Version", 2),
			k.SetStringsValue("Name", names),
			k.SetDWordValue("ConfigOptions", 8), // use GenericDNSServers
			k.SetStringValue("GenericDNSServers", ResolverAddress.Addr().String()),
			k.SetStringValue("Comment", "Arash VPN: finds the proxy server while other traffic is blocked"),
		); err != nil {
			return fmt.Errorf("add the DNS rule: %w", err)
		}
	}
	reloadDNS()
	return nil
}

// reloadDNS makes the Windows DNS service read its rules again.
func reloadDNS() {
	if m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT); err == nil {
		defer windows.CloseServiceHandle(m)
		name, _ := windows.UTF16PtrFromString("Dnscache")
		if svc, err := windows.OpenService(m, name, windows.SERVICE_PAUSE_CONTINUE); err == nil {
			var status windows.SERVICE_STATUS
			windows.ControlService(svc, windows.SERVICE_CONTROL_PARAMCHANGE, &status)
			windows.CloseServiceHandle(svc)
		}
	}
	windnsapi.FlushResolverCache()
}

// systemServers returns the DNS servers of the real network adapters.
func systemServers(tunnel []netip.Prefix) []netip.AddrPort {
	size := uint32(16 << 10)
	var buf []byte
	for range 4 {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			return nil
		}
		buf = nil
	}
	if buf == nil {
		return nil
	}
	var out []netip.AddrPort
adapters:
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok {
				for _, p := range tunnel {
					if p.Contains(ip.Unmap()) {
						continue adapters
					}
				}
			}
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			ip, ok := netip.AddrFromSlice(d.Address.IP())
			if !ok || ip.Unmap() == ResolverAddress.Addr() || strings.HasPrefix(ip.String(), "fec0:") { // placeholders of Windows
				continue
			}
			ip = ip.Unmap()
			if ip.IsLinkLocalUnicast() && ip.Is6() {
				ip = ip.WithZone(fmt.Sprint(a.Ipv6IfIndex))
			}
			out = append(out, netip.AddrPortFrom(ip, 53))
		}
	}
	return out
}
