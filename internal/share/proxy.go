package share

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"sync"
	"time"
)

type dialFunc func(ctx context.Context, address string) (net.Conn, error)

// proxy serves SOCKS5 and HTTP proxy clients on the same port.
type proxy struct {
	dial dialFunc
	web  *http.Server
	in   connQueue
}

func newProxy(dial dialFunc) *proxy {
	p := &proxy{dial: dial, in: connQueue{conns: make(chan net.Conn), done: make(chan struct{})}}
	forward := &httputil.ReverseProxy{
		Rewrite:  func(r *httputil.ProxyRequest) {}, // the request already has its full address
		ErrorLog: log.New(io.Discard, "", 0),
		Transport: &http.Transport{
			DialContext:     func(ctx context.Context, _, address string) (net.Conn, error) { return dial(ctx, address) },
			IdleConnTimeout: 30 * time.Second, DisableCompression: true,
		},
	}
	p.web = &http.Server{
		ReadHeaderTimeout: 20 * time.Second, IdleTimeout: 2 * time.Minute, ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodConnect:
				p.connect(w, r)
			case r.URL.Scheme == "http" && r.URL.Host != "":
				forward.ServeHTTP(w, r)
			default:
				http.Error(w, "This is a proxy.", http.StatusBadRequest)
			}
		}),
	}
	go p.web.Serve(&p.in)
	return p
}

func (p *proxy) Close() { p.web.Close() }

// handle serves one client and closes conn when done.
func (p *proxy) handle(conn net.Conn) {
	r := bufio.NewReader(conn)
	conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	first, err := r.Peek(1)
	if err != nil {
		conn.Close()
		return
	}
	c := &bufferedConn{conn, r}
	if first[0] != 5 {
		conn.SetReadDeadline(time.Time{})
		select {
		case p.in.conns <- c:
		case <-p.in.done:
			conn.Close()
		}
		return
	}
	defer conn.Close()
	p.socks(c)
}

func (p *proxy) connect(w http.ResponseWriter, r *http.Request) {
	up, err := p.dial(r.Context(), r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Time{})
	io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
	relay(&bufferedConn{conn, buffered.Reader}, up)
}

func (p *proxy) socks(conn net.Conn) error {
	var b [256]byte
	if _, err := io.ReadFull(conn, b[:2]); err != nil {
		return err
	}
	methods := b[2 : 2+min(int(b[1]), 254)]
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	conn.Write([]byte{5, 0})
	if _, err := io.ReadFull(conn, b[:4]); err != nil {
		return err
	}
	fail := func(code byte) error {
		_, err := conn.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
		return errors.Join(errors.New("refused"), err)
	}
	command, kind := b[1], b[3]
	size := map[byte]int{1: 4, 4: 16}[kind]
	if kind == 3 {
		if _, err := io.ReadFull(conn, b[:1]); err != nil {
			return err
		}
		size = int(b[0])
	}
	if size == 0 {
		return fail(8)
	}
	host := make([]byte, size+2)
	if _, err := io.ReadFull(conn, host); err != nil {
		return err
	}
	if command != 1 { // only TCP
		return fail(7)
	}
	name := string(host[:size])
	if kind != 3 {
		name = net.IP(host[:size]).String()
	}
	conn.SetReadDeadline(time.Time{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	up, err := p.dial(ctx, net.JoinHostPort(name, strconv.Itoa(int(binary.BigEndian.Uint16(host[size:])))))
	cancel()
	if err != nil {
		return fail(4)
	}
	defer up.Close()
	if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	relay(conn, up)
	return nil
}

// relay copies both ways until both directions have ended, or one has failed.
func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	one := func(to, from net.Conn) {
		defer wg.Done()
		_, err := io.Copy(to, from)
		if half, ok := to.(interface{ CloseWrite() error }); err == nil && ok {
			half.CloseWrite()
			return
		}
		a.Close()
		b.Close()
	}
	wg.Add(2)
	go one(a, b)
	one(b, a)
	wg.Wait()
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *bufferedConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return c.Conn.Close()
}

// connQueue hands connections to the HTTP server.
type connQueue struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (q *connQueue) Accept() (net.Conn, error) {
	select {
	case c := <-q.conns:
		return c, nil
	case <-q.done:
		return nil, net.ErrClosed
	}
}
func (q *connQueue) Close() error   { q.once.Do(func() { close(q.done) }); return nil }
func (q *connQueue) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
