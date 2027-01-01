package share

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// target is a server as the user's own SSH settings describe it.
type target struct {
	name      string // as the user wrote it
	address   string // host:port
	hostKey   string // what known_hosts calls it
	user      string
	keys      []string
	known     []string
	agent     string
	via       string // a SOCKS5 proxy to connect through, or ""
	viaTarget string // what to ask it for
	unusable  error
}

var agentName = map[bool]string{true: "the Windows ssh-agent service", false: "ssh-agent"}[runtime.GOOS == "windows"]

var sshOptions []string // for the tests

// findTarget asks the installed ssh program, so that names, ports and keys
// from ~/.ssh/config work here exactly as in a terminal. Nothing is connected.
func findTarget(ctx context.Context, server string) (*target, error) {
	program := "ssh"
	if runtime.GOOS == "windows" {
		program = filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh.exe")
		if _, err := os.Stat(program); err != nil {
			program = "ssh.exe"
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, append(sshOptions, "-G", server)...)
	home := asUser(cmd)
	var problem bytes.Buffer
	cmd.Stderr = &problem
	out, err := cmd.Output()
	if errors.Is(err, exec.ErrNotFound) {
		if runtime.GOOS == "windows" {
			return nil, errors.New("the OpenSSH client is not installed; add it under Windows Settings, Optional features")
		}
		return nil, errors.New("the OpenSSH client is not installed")
	}
	if err != nil {
		return nil, fmt.Errorf("read the SSH settings for %s: %w %s", server, err, strings.TrimSpace(problem.String()))
	}
	t := parseTarget(server, string(out), home)
	return t, t.unusable
}

func parseTarget(server, settings, home string) *target {
	t := &target{name: server}
	expand := func(path string) string {
		path = strings.Trim(path, `"`)
		if rest, ok := strings.CutPrefix(path, "~"); ok {
			path = home + rest
		}
		return filepath.FromSlash(strings.ReplaceAll(strings.ReplaceAll(path, "%d", home), "__PROGRAMDATA__", os.Getenv("ProgramData")))
	}
	host, port, alias, command := "", "22", "", ""
	for _, line := range strings.Split(settings, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch strings.ToLower(key) {
		case "hostname":
			host = value
		case "port":
			port = value
		case "user":
			t.user = value
		case "hostkeyalias":
			alias = value
		case "identityfile":
			t.keys = append(t.keys, expand(value))
		case "identityagent":
			t.agent = expand(value)
		case "userknownhostsfile", "globalknownhostsfile":
			for _, f := range splitPaths(value) {
				t.known = append(t.known, expand(f))
			}
		case "proxycommand":
			if value != "none" {
				command = value
			}
		case "proxyjump":
			if value != "" && value != "none" {
				t.unusable = fmt.Errorf("%s is reached through a jump host (ProxyJump) in your SSH settings, which is not supported here", server)
			}
		}
	}
	if command != "" {
		var ok bool
		if t.via, t.viaTarget, ok = proxyOf(command, strings.Trim(host, "[]"), port); !ok {
			t.unusable = fmt.Errorf("this ProxyCommand in your SSH settings for %s is not supported here: %s. Only a SOCKS5 proxy works, for example: nc -X 5 -x 127.0.0.1:1080 %%h %%p", server, command)
		}
	}
	// On Windows this may be DOMAIN\name.
	if t.user == "" {
		if u, err := user.Current(); err == nil {
			t.user = u.Username
		}
	}
	t.user = t.user[strings.LastIndexByte(t.user, '\\')+1:]
	t.address = net.JoinHostPort(strings.Trim(host, "[]"), port)
	t.hostKey = t.address
	if alias != "" {
		t.hostKey = net.JoinHostPort(alias, "22")
	}
	return t
}

// splitPaths separates paths that ssh lists without quotes, although a Windows
// user name, and so its folder, can contain spaces.
func splitPaths(value string) (paths []string) {
	for _, part := range strings.Fields(value) {
		if paths == nil || strings.ContainsRune(`/\~%"_`, rune(part[0])) || len(part) > 2 && part[1] == ':' {
			paths = append(paths, part)
		} else {
			paths[len(paths)-1] += " " + part
		}
	}
	return paths
}

// clientConfig prepares the login. close must be called after connecting.
func (t *target) clientConfig() (c *ssh.ClientConfig, closeAgent func(), err error) {
	check, algorithms, err := t.hostKeys()
	if err != nil {
		return nil, nil, err
	}
	var signers []ssh.Signer
	var locked []string
	for _, path := range t.keys {
		data, err := os.ReadFile(path)
		if err != nil {
			continue // ssh lists its default names whether they exist or not
		}
		s, err := ssh.ParsePrivateKey(data)
		var needsPassphrase *ssh.PassphraseMissingError
		if errors.As(err, &needsPassphrase) {
			locked = append(locked, path)
		} else if err == nil {
			signers = append(signers, s)
		}
	}
	closeAgent = func() {}
	if conn, err := dialAgent(t.agent); err == nil {
		closeAgent = func() { conn.Close() }
		more, _ := agent.NewClient(conn).Signers()
		for _, s := range more {
			if !slices.ContainsFunc(signers, func(have ssh.Signer) bool {
				return bytes.Equal(have.PublicKey().Marshal(), s.PublicKey().Marshal())
			}) {
				signers = append(signers, s)
			}
		}
	}
	if len(signers) == 0 {
		closeAgent()
		if locked != nil {
			return nil, nil, fmt.Errorf("the key %s has a passphrase; add it to %s with ssh-add", locked[0], agentName)
		}
		return nil, nil, fmt.Errorf("no SSH key was found for %s; logging in with a password is not supported", t.name)
	}
	return &ssh.ClientConfig{
		User: t.user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signers...)},
		HostKeyCallback: check, HostKeyAlgorithms: algorithms,
	}, closeAgent, nil
}

// hostKeys only accepts a server that ssh already knows.
func (t *target) hostKeys() (ssh.HostKeyCallback, []string, error) {
	var files []string
	for _, f := range t.known {
		if _, err := os.Stat(f); err == nil {
			files = append(files, f)
		}
	}
	unknown := fmt.Errorf("the server's identity is not known yet; connect once with \"ssh %s\" in a terminal and confirm it", t.name)
	if files == nil {
		return nil, nil, unknown
	}
	check, err := knownhosts.New(files...)
	if err != nil {
		return nil, nil, err
	}
	// Ask with a key that cannot match, to learn which kinds are known. The
	// server would otherwise pick a kind that is not in the file.
	var mismatch *knownhosts.KeyError
	probe := check(t.hostKey, &net.TCPAddr{IP: net.IPv4zero}, noKey{})
	if !errors.As(probe, &mismatch) || len(mismatch.Want) == 0 {
		return nil, nil, unknown
	}
	var algorithms []string
	for _, k := range mismatch.Want {
		if kind := k.Key.Type(); kind == ssh.KeyAlgoRSA {
			algorithms = append(algorithms, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		} else {
			algorithms = append(algorithms, kind)
		}
	}
	return func(_ string, remote net.Addr, key ssh.PublicKey) error {
		err := check(t.hostKey, remote, key)
		if errors.As(err, &mismatch) {
			return errors.New("the server's identity has changed; if you expected that, remove the old one with ssh-keygen -R")
		}
		return err
	}, algorithms, nil
}

type noKey struct{}

func (noKey) Type() string                        { return "none" }
func (noKey) Marshal() []byte                     { return []byte("none") }
func (noKey) Verify([]byte, *ssh.Signature) error { return errors.New("no key") }

// run executes a script on the server. It goes through standard input, so the
// login shell does not have to understand it.
func run(c *ssh.Client, script string) (string, error) {
	s, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	s.Stdin = strings.NewReader(script)
	out, err := s.Output("exec sh -s")
	return string(out), err
}

// owner identifies the server's process that holds our listener. The start
// time makes sure that a later process with the same number is not meant.
type owner struct {
	PID   int    `json:"pid"`
	Start string `json:"start"`
}

// inspect returns our connection's process, and the addresses that listen on port.
func inspect(c *ssh.Client, port int) (o owner, addresses []string, err error) {
	out, err := run(c, fmt.Sprintf(`p=$$
while [ "$p" -gt 1 ] && read -r name < /proc/$p/comm; do
  case $name in sshd*) echo "owner $p $(cut -d' ' -f22 /proc/$p/stat)"; break;; esac
  while read -r key value; do [ "$key" = PPid: ] && p=$value && break; done < /proc/$p/status
done
grep -hi ':%04X [0-9A-F]*:0000 0A ' /proc/net/tcp /proc/net/tcp6
exit 0
`, port))
	if err != nil {
		return o, nil, err
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "owner" {
			o.PID, _ = strconv.Atoi(f[1])
			o.Start = f[2]
		} else if len(f) > 3 {
			address, _, _ := strings.Cut(f[1], ":")
			addresses = append(addresses, address)
		}
	}
	return o, addresses, nil
}

func isLoopback(procAddress string) bool {
	return len(procAddress) == 8 && strings.HasSuffix(procAddress, "7F") ||
		procAddress == "00000000000000000000000001000000"
}

// clearLeftover ends the SSH connection that still holds port: the one an
// earlier run left behind, or, where the server lets us see it, another one
// that only forwards ports. Other programs are never touched.
func clearLeftover(c *ssh.Client, port int, last owner) {
	run(c, fmt.Sprintf(`last=%d
if [ "$last" -gt 1 ] && [ "$(cut -d' ' -f22 /proc/$last/stat 2>/dev/null)" = '%s' ]; then kill "$last"; fi
inodes=$(grep -hi ':%04X [0-9A-F]*:0000 0A ' /proc/net/tcp /proc/net/tcp6 | while read -r a b c d e f g h i inode rest; do echo "socket:.$inode[]]"; done)
[ -n "$inodes" ] && for p in /proc/[0-9]*; do
  case "$(tr '\0' ' ' < $p/cmdline)" in
    "sshd: /"*|*@pts/*) ;;
    "sshd: "*|"sshd-session: "*) ls -l $p/fd | grep -q "$inodes" && kill "${p#/proc/}";;
  esac
done 2>/dev/null
exit 0
`, last.PID, strings.Map(func(r rune) rune {
		if r < '0' || r > '9' {
			return -1
		}
		return r
	}, last.Start), port))
}
