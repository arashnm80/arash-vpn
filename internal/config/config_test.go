package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestAppRegex(t *testing.T) {
	cases := []struct {
		entry, path string
		want        bool
	}{
		{"chrome.exe", `C:\Program Files\Google\Chrome\Application\Chrome.exe`, true},
		{"chrome.exe", `C:\x\notchrome.exe`, false},
		{"chrome.exe", `C:\chrome.exe\other.exe`, false},
		{"chrome", `C:\x\chrome.exe`, true},
		{"chrome", `/usr/bin/chrome`, true},
		{"steam*.exe", `D:\Steam\steamwebhelper.exe`, true},
		{`C:\Games\`, `c:\games\foo\bar.exe`, true},
		{`C:\Games\`, `C:\Games2\bar.exe`, false},
		{`"C:\a (x86)\b.exe"`, `C:\a (x86)\b.exe`, true},
		{`C:/a/b.exe`, `C:\a\b.exe`, true},
	}
	for _, c := range cases {
		if got := regexp.MustCompile(AppRegex(c.entry)).MatchString(c.path); got != c.want {
			t.Errorf("%s on %s: got %v", c.entry, c.path, got)
		}
	}
}

func TestParseDomain(t *testing.T) {
	ok := map[string]Domain{
		"Example.com":             {DomainTree, "example.com"},
		"*.example.com":           {DomainSub, "example.com"},
		"=example.com":            {DomainExact, "example.com"},
		"https://example.com:8/x": {DomainTree, "example.com"},
		"*ads*":                   {DomainPattern, "^.*ads.*$"},
		"geosite:category-ir":     {DomainList, "category-ir"},
		"bücher.de":               {DomainTree, "xn--bcher-kva.de"},
	}
	for in, want := range ok {
		if got, err := ParseDomain(in); err != nil || got != want {
			t.Errorf("%s: got %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "a b", "1.2.3.4", "geosite:../x", "=*.a.com", "a/b"} {
		if got, err := ParseDomain(in); err == nil {
			t.Errorf("%q accepted as %v", in, got)
		}
	}
}

func TestParseIPs(t *testing.T) {
	for in, want := range map[string][2]string{
		"1.2.3.4":           {"1.2.3.4", "1.2.3.4"},
		"10.1.2.3/8":        {"10.0.0.0", "10.255.255.255"},
		"1.1.1.1 - 1.1.1.9": {"1.1.1.1", "1.1.1.9"},
		"2001:db8::/32":     {"2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"},
	} {
		a, b, err := ParseIPs(in)
		if err != nil || a.String() != want[0] || b.String() != want[1] {
			t.Errorf("%s: got %v %v %v", in, a, b, err)
		}
	}
	for _, in := range []string{"1.2.3", "1.1.1.9-1.1.1.1", "1.1.1.1-::1", "1.1.1.1/33"} {
		if _, _, err := ParseIPs(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestParsePortsAndDNS(t *testing.T) {
	if a, b, err := ParsePorts("8000-9000"); err != nil || a != 8000 || b != 9000 {
		t.Error(a, b, err)
	}
	for _, in := range []string{"0", "70000", "9-1", "x", "-5"} {
		if _, _, err := ParsePorts(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	for in, want := range map[string]DNS{
		"https://1.1.1.1/dns-query": {"https", "1.1.1.1", 443, "/dns-query"},
		"tls://dns.google":          {"tls", "dns.google", 853, ""},
		"8.8.8.8":                   {"tcp", "8.8.8.8", 53, ""},
		"2606:4700:4700::1111":      {"tcp", "2606:4700:4700::1111", 53, ""},
	} {
		if got, err := ParseDNS(in); err != nil || got != want {
			t.Errorf("%s: got %+v, %v", in, got, err)
		}
	}
	if _, err := ParseDNS("ftp://x"); err == nil {
		t.Error("ftp accepted")
	}
}

func TestSaveLoadAndValidate(t *testing.T) {
	c := Default()
	c.Proxies = []Proxy{{ID: "a", Host: " 127.0.0.1 ", Port: 1080}}
	c.Rules = []Rule{{ID: "r", Enabled: true, Countries: []string{"ir"}, Action: ActionDirect}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sub", "config.json")
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	got, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Rules[0].Countries[0] != "IR" || got.Proxies[0].Name != "127.0.0.1:1080" || got.Proxies[0].UDP != UDPSocks {
		t.Errorf("unexpected %+v", got)
	}
	got.Rules = append(got.Rules, Rule{ID: "empty", Action: ActionBlock})
	if got.Validate() == nil {
		t.Error("a rule without conditions was accepted")
	}
	got.Rules = []Rule{{ID: "x", Ports: []string{"1"}, Action: ActionProxy, ProxyID: "gone"}}
	if got.Validate() == nil {
		t.Error("a rule with a deleted proxy was accepted")
	}
}

func TestDirectDNS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	// A file from before the option existed.
	old := `{"proxies":[{"id":"a","host":"127.0.0.1","port":1080}],"rules":[{"id":"r","name":"x","enabled":true,"apps":["a.exe"],"action":"direct"}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	c, damaged, err := Load(path)
	if err != nil || damaged != nil || c.Rules[0].DirectDNS {
		t.Fatal(c, damaged, err)
	}
	save := func() string {
		if err := c.Save(path); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(path)
		return string(data)
	}
	if strings.Contains(save(), "directDns") {
		t.Error("the option is written although it is off")
	}
	c.Rules[0].DirectDNS = true
	save()
	if c, _, err = Load(path); err != nil || !c.Rules[0].DirectDNS {
		t.Error("the option was lost", err)
	}
	c.Rules[0].Enabled = false // must survive, for when the rule is switched on again
	if c.Validate() != nil || !c.Rules[0].DirectDNS {
		t.Error("a disabled rule lost the option")
	}
	for _, r := range []Rule{
		{ID: "1", Apps: []string{"a.exe"}, Action: ActionProxy},
		{ID: "2", Apps: []string{"a.exe"}, Action: ActionBlock},
		{ID: "3", Domains: []string{"a.com"}, Action: ActionDirect},
		{ID: "4", Apps: []string{" "}, Ports: []string{"53"}, Action: ActionDirect},
	} {
		r.DirectDNS = true
		c.Rules = []Rule{r}
		if err := c.Validate(); err != nil || c.Rules[0].DirectDNS {
			t.Errorf("rule %s: kept %v, %v", r.ID, c.Rules[0].DirectDNS, err)
		}
	}
}
