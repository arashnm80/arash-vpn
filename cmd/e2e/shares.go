package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	osuser "os/user"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshServer stands in for a server that gets a share. It answers the app's
// questions about /proc, which Windows does not have.
type sshServer struct {
	address string // on the real network adapter
	from    atomic.Value
}

// startSSH also adds a key and the server's identity to ~/.ssh, where ssh looks
// for them. clean puts things back.
func startSSH() (s *sshServer, clean func(), err error) {
	probe, err := net.Dial("udp", "192.0.2.1:9") // sends nothing; finds the adapter
	if err != nil {
		return nil, nil, err
	}
	ip := probe.LocalAddr().(*net.UDPAddr).IP.String()
	probe.Close()
	l, err := net.Listen("tcp", ip+":0")
	if err != nil {
		return nil, nil, err
	}
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	_, userKey, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hostKey)
	user, _ := ssh.NewSignerFromKey(userKey)
	block, err := ssh.MarshalPrivateKey(userKey, "")
	if err != nil {
		return nil, nil, err
	}
	s = &sshServer{address: l.Addr().String()}
	_, port, _ := net.SplitHostPort(s.address)
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil, err
	}
	if u, err := osuser.Lookup(os.Getenv("SUDO_USER")); err == nil && os.Getenv("SUDO_USER") != "" {
		home = u.HomeDir // the app uses the keys of the person behind sudo
	}
	dir := filepath.Join(home, ".ssh")
	os.MkdirAll(dir, 0o700)
	key := ""
	for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			key = f.Name()
			f.Write(pem.EncodeToMemory(block))
			f.Close()
			break
		}
	}
	if key == "" {
		return nil, nil, fmt.Errorf("every default key name in %s is taken", dir)
	}
	known := filepath.Join(dir, "known_hosts")
	before, readErr := os.ReadFile(known)
	line := fmt.Appendf(nil, "\n[%s]:%s %s", ip, port, ssh.MarshalAuthorizedKey(host.PublicKey()))
	if err := os.WriteFile(known, append(before[:len(before):len(before)], line...), 0o600); err != nil {
		os.Remove(key)
		return nil, nil, err
	}
	clean = func() {
		os.Remove(key)
		if readErr != nil {
			os.Remove(known)
		} else {
			os.WriteFile(known, before, 0o600)
		}
	}

	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if string(key.Marshal()) != string(user.PublicKey().Marshal()) {
			return nil, fmt.Errorf("unknown key")
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.from.Store(c.RemoteAddr().String())
			go serveSSH(c, cfg)
		}
	}()
	return s, clean, nil
}

type forward struct {
	Host string
	Port uint32
}

type forwarded struct {
	Host   string
	Port   uint32
	Origin string
	From   uint32
}

func serveSSH(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	conn, channels, requests, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		fmt.Println("     ssh server:", err)
		return
	}
	var port atomic.Uint32
	go func() {
		for r := range requests {
			var f forward
			if r.Type != "tcpip-forward" || ssh.Unmarshal(r.Payload, &f) != nil {
				r.Reply(false, nil)
				continue
			}
			l, err := net.Listen("tcp", fmt.Sprintf("%s:%d", f.Host, f.Port))
			r.Reply(err == nil, nil)
			if err != nil {
				continue
			}
			port.Store(f.Port)
			go func() { conn.Wait(); l.Close() }()
			go func() {
				for {
					in, err := l.Accept()
					if err != nil {
						return
					}
					ch, rs, err := conn.OpenChannel("forwarded-tcpip", ssh.Marshal(forwarded{f.Host, f.Port, "127.0.0.1", 1}))
					if err != nil {
						in.Close()
						continue
					}
					go ssh.DiscardRequests(rs)
					go join(in, ch)
				}
			}()
		}
	}()
	for n := range channels {
		if n.ChannelType() == "direct-tcpip" {
			var f forwarded
			ssh.Unmarshal(n.ExtraData(), &f)
			out, err := net.Dial("tcp", net.JoinHostPort(f.Host, fmt.Sprint(f.Port)))
			if err != nil {
				n.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			ch, rs, _ := n.Accept()
			go ssh.DiscardRequests(rs)
			go join(out, ch)
			continue
		}
		ch, rs, err := n.Accept()
		if err != nil {
			continue
		}
		go func() {
			for r := range rs {
				r.Reply(r.Type == "exec", nil)
				if r.Type == "exec" {
					io.Copy(io.Discard, ch) // the script
					fmt.Fprintf(ch, "owner 2 3\n   0: 0100007F:%04X 00000000:0000 0A 0\n", port.Load())
					ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
					ch.Close()
				}
			}
		}()
	}
}

func join(c net.Conn, ch ssh.Channel) {
	go func() { io.Copy(ch, c); ch.CloseWrite() }()
	io.Copy(c, ch)
	c.Close()
	ch.Close()
}

// through sends a request by way of a proxy on this computer.
func through(port int, target string) string {
	proxy := &url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", port)}
	c := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	resp, err := c.Get(target)
	if err != nil {
		return "FAIL " + err.Error() // the stand-in proxy's reply is not HTTP, so it shows up here
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
	return fmt.Sprintf("HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(b)))
}
