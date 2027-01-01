package share

import (
	"context"
	"fmt"
	"net"
	"path"
	"strings"

	xproxy "golang.org/x/net/proxy"
)

// proxyOf understands a ProxyCommand that only connects through a SOCKS5
// proxy, as nc, ncat and connect do, and returns the proxy's address and the
// host and port to ask it for. The app connects by itself: it would have to
// run the command as administrator.
func proxyOf(command, host, port string) (via, address string, ok bool) {
	words := splitCommand(command)
	if len(words) > 0 && words[0] == "exec" {
		words = words[1:]
	}
	if len(words) == 0 {
		return "", "", false
	}
	program := strings.ToLower(path.Base(strings.ReplaceAll(words[0], `\`, "/")))
	program = strings.TrimSuffix(program, ".exe")
	// For each program: the flag for the proxy, those that take a value, and those that stand alone.
	var flag, valued, alone string
	kind := "5" // what the command uses if it does not say
	switch program {
	case "nc", "netcat", "nc.openbsd":
		flag, valued, alone = "-x", " -x -X -w ", " -v -n -4 "
	case "ncat":
		flag, valued, alone = "--proxy", " --proxy --proxy-type -w ", " -v -n -4 "
		kind = "http"
	case "connect", "connect-proxy":
		flag, valued, alone = "-S", " -S -w ", " -d -n -5 "
	default:
		return "", "", false
	}
	var target []string
	for i := 1; i < len(words); i++ {
		name, value, joined := words[i], "", false
		if !strings.HasPrefix(name, "-") {
			target = append(target, name)
			continue
		}
		if strings.HasPrefix(name, "--") {
			name, value, joined = strings.Cut(name, "=")
		} else if len(name) > 2 && strings.Contains(valued, " "+name[:2]+" ") {
			name, value, joined = name[:2], name[2:], true // -X5
		}
		if !strings.Contains(valued, " "+name+" ") {
			if joined || !strings.Contains(alone, " "+name+" ") {
				return "", "", false
			}
			continue
		}
		if !joined {
			if i++; i == len(words) {
				return "", "", false
			}
			value = words[i]
		}
		switch name {
		case flag:
			via = value
		case "-X", "--proxy-type":
			kind = strings.TrimPrefix(strings.ToLower(value), "socks")
		}
	}
	if via == "" || kind != "5" || len(target) != 2 || strings.Contains(via, "@") {
		return "", "", false
	}
	if _, _, err := net.SplitHostPort(via); err != nil {
		via = net.JoinHostPort(strings.Trim(via, "[]"), "1080")
	}
	fill := strings.NewReplacer("%%", "%", "%h", host, "%p", port)
	return via, net.JoinHostPort(strings.Trim(fill.Replace(target[0]), "[]"), fill.Replace(target[1])), true
}

// splitCommand splits at spaces outside quotes. A backslash is an ordinary
// character, as in Windows paths.
func splitCommand(command string) (words []string) {
	var word strings.Builder
	var quote rune
	started := false
	for _, r := range command + " " {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '"' || r == '\''):
			quote, started = r, true
		case quote == 0 && (r == ' ' || r == '\t'):
			if started {
				words = append(words, word.String())
			}
			word.Reset()
			started = false
		default:
			word.WriteRune(r)
			started = true
		}
	}
	return words
}

type forward func(ctx context.Context, network, address string) (net.Conn, error)

func (f forward) Dial(network, address string) (net.Conn, error) {
	return f(context.Background(), network, address)
}
func (f forward) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// dialServer connects to an SSH server, through a proxy if the user's SSH
// settings say so, and never in another way than they say.
func (m *Manager) dialServer(ctx context.Context, t *target) (net.Conn, error) {
	if t.via == "" {
		c, err := m.direct.dial(ctx, t.address, false)
		if err != nil {
			return nil, fmt.Errorf("connect to %s: %w", t.name, err)
		}
		return c, nil
	}
	ctx, cancel := context.WithTimeout(ctx, timing.setup)
	defer cancel()
	var absent error
	socks, err := xproxy.SOCKS5("tcp", t.via, nil, forward(func(ctx context.Context, _, address string) (c net.Conn, err error) {
		c, absent = m.dialUpstream(ctx, address)
		return c, absent
	}))
	if err != nil {
		return nil, err
	}
	c, err := socks.(xproxy.ContextDialer).DialContext(ctx, "tcp", t.viaTarget)
	if absent != nil {
		return nil, fmt.Errorf("the proxy at %s does not answer, and your SSH settings reach %s through it; start the program that provides it", t.via, t.name)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to %s through the proxy at %s: %w", t.name, t.via, err)
	}
	return c, nil
}
