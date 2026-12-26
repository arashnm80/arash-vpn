package config

import "testing"

func TestShares(t *testing.T) {
	ok := func() *Config {
		c := Default()
		c.Proxies = []Proxy{{ID: "p", Host: "127.0.0.1", Port: 10808}}
		c.Shares = []Share{{ID: "a", Server: "my-server", Port: 11000, Exit: "proxy"}, {ID: "b", Server: "ssh://me@203.0.113.7:2222", Port: 11000, Exit: "direct"}}
		return c
	}
	if err := ok().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"an ssh option as server": func(c *Config) { c.Shares[0].Server = "-oProxyCommand=calc" },
		"a command in the server": func(c *Config) { c.Shares[0].Server = "a;b" },
		"the same port twice":     func(c *Config) { c.Shares[1].Server = "my-server" },
		"a system port":           func(c *Config) { c.Shares[0].Port = 22 },
		"no proxy":                func(c *Config) { c.Proxies = nil },
		"an unknown exit":         func(c *Config) { c.Shares[0].Exit = "block" },
		"the reserved id":         func(c *Config) { c.Shares[0].ID = "local" },
		"the VPN's own port":      func(c *Config) { c.Settings.DirectPort = 10808 },
	} {
		c := ok()
		change(c)
		if c.Validate() == nil {
			t.Error("accepted:", name)
		}
	}
}
