package bridge

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

type measuredConn struct {
	net.Conn
	up, down *int64
}

func (c *measuredConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	atomic.AddInt64(c.up, int64(n))
	return n, err
}
func (c *measuredConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	atomic.AddInt64(c.down, int64(n))
	return n, err
}
func (c *measuredConn) CloseWrite() error {
	if h, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return h.CloseWrite()
	}
	return c.Conn.Close()
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }
func (c *bufferedConn) CloseWrite() error {
	if h, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return h.CloseWrite()
	}
	return c.Close()
}

// Preserve TCP half-close so clients that finish uploading can still read a reply.
func relay(a, b net.Conn) {
	defer a.Close()
	defer b.Close()
	done := make(chan struct{}, 2)
	copyOne := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
	}
	go func() { copyOne(a, b); done <- struct{}{} }()
	go func() { copyOne(b, a); done <- struct{}{} }()
	<-done
	// Bound peers that never complete the other half after EOF.
	a.SetDeadline(time.Now().Add(30 * time.Second))
	b.SetDeadline(time.Now().Add(30 * time.Second))
	<-done
}

func Run(c Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if c.Role == "foreign" {
		server := &http.Server{Addr: c.Listen, Handler: foreignHandler(c), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}}
		go func() { <-ctx.Done(); server.Close() }()
		log.Printf("foreign listener %s; exits=%d", c.Listen, len(c.Exits))
		err := server.ListenAndServeTLS(c.Cert, c.Key)
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
	listeners := []net.Listener{}
	// Bind all listeners before serving; a collision must fail the whole service.
	defer func() {
		for _, l := range listeners {
			l.Close()
		}
	}()
	for _, m := range c.Mappings {
		l, err := net.Listen("tcp", m.Listen)
		if err != nil {
			return err
		}
		listeners = append(listeners, l)
	}
	for i, m := range c.Mappings {
		var remote Remote
		for _, r := range c.Remotes {
			if r.ID == m.RemoteID {
				remote = r
				break
			}
		}
		log.Printf("SOCKS %s -> remote=%s exit=%s", m.Listen, remote.Name, m.ExitID)
		go serveSOCKS(ctx, listeners[i], remote, m.ExitID)
	}
	<-ctx.Done()
	return nil
}

func foreignHandler(c Config) http.Handler {
	var active, total, uploaded, downloaded int64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		supplied := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		valid := subtle.ConstantTimeCompare([]byte(supplied), []byte(c.Token))
		for _, token := range c.LegacyTokens {
			valid |= subtle.ConstantTimeCompare([]byte(supplied), []byte(token))
		}
		for _, key := range c.APIKeys {
			valid |= subtle.ConstantTimeCompare([]byte(supplied), []byte(key.Token))
		}
		if valid != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		if r.Method == "GET" && r.URL.Path == "/v1/exits" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(struct {
				Exits      []Exit `json:"exits"`
				Active     int64  `json:"active_connections"`
				Total      int64  `json:"total_connections"`
				Uploaded   int64  `json:"bytes_upload"`
				Downloaded int64  `json:"bytes_download"`
			}{c.Exits, atomic.LoadInt64(&active), atomic.LoadInt64(&total), atomic.LoadInt64(&uploaded), atomic.LoadInt64(&downloaded)})
			return
		}
		if r.Method != "CONNECT" || (r.URL.Path != "/v1/tunnel" && r.URL.Path != "/v1/udp") {
			http.NotFound(w, r)
			return
		}
		var source net.IP
		for _, e := range c.Exits {
			if e.ID == r.Header.Get("X-Exit-ID") {
				source = net.ParseIP(e.IP)
				break
			}
		}
		if source == nil {
			http.Error(w, "unknown exit", 404)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		network := "tcp"
		if r.URL.Path == "/v1/udp" {
            select { case udpForeignSessions <- struct{}{}: defer func(){ <-udpForeignSessions }(); default: http.Error(w, "UDP capacity reached", 503); return }
            network = "udp"
        }
		dest, err := dialDestinationNetwork(ctx, r.Header.Get("X-Target"), source, c.AllowPrivate, network)
		if err != nil {
			http.Error(w, "destination connection failed", 502)
			return
		}
		defer dest.Close()
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "unsupported transport", 500)
			return
		}
		conn, rw, err := hijacker.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if err = rw.Flush(); err != nil {
			return
		}
		conn.SetDeadline(time.Time{})
		atomic.AddInt64(&active, 1)
		atomic.AddInt64(&total, 1)
		defer atomic.AddInt64(&active, -1)
		measured := &measuredConn{Conn: &bufferedConn{conn, rw.Reader}, up: &uploaded, down: &downloaded}
		if network == "udp" { relayDatagrams(measured, dest); return }
		relay(measured, dest)
	})
}

func blockedIP(ip net.IP) bool {
	// Include CGNAT, IPv4-mapped IPv6, benchmark, documentation and special ranges.
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32"} {
		_, n, _ := net.ParseCIDR(s)
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
func dialDestination(ctx context.Context, target string, source net.IP, allowPrivate bool) (net.Conn, error) {
	return dialDestinationNetwork(ctx, target, source, allowPrivate, "tcp")
}

func dialDestinationNetwork(ctx context.Context, target string, source net.IP, allowPrivate bool, network string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	if err = validAddr(target, false); err != nil {
		return nil, err
	}
	// Resolve once on the foreign server and dial the vetted IP, preventing DNS rebinding.
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var last error = errors.New("no permitted destination matching exit address family")
	for _, entry := range ips {
		ip := entry.IP
		if (ip.To4() != nil) != (source.To4() != nil) || (!allowPrivate && blockedIP(ip)) {
			continue
		}
		dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: source}, Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		if network == "udp" { dialer.LocalAddr = &net.UDPAddr{IP: source} }
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

func openTunnel(remote Remote, exit, target string) (net.Conn, error) {
	if remote.Transport == "hedioum" {
		return openHedioum(remote, exit, target)
	}
	return openSingleTunnel(remote, exit, target, 15*time.Second)
}

func openSingleTunnel(remote Remote, exit, target string, timeout time.Duration) (net.Conn, error) {
	return openTunnelPath(remote, exit, target, timeout, "/v1/tunnel")
}

func openTunnelPath(remote Remote, exit, target string, timeout time.Duration, path string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", remote.Address, PinnedTLS(remote.Fingerprint))
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			conn.Close()
		}
	}()
	// Carrier setup is bounded separately from the foreign destination dial
	// (which may legitimately take up to 15 seconds).
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	// Origin-form CONNECT is private to this protocol; destination stays in a validated header.
	req, err := http.NewRequest("CONNECT", "https://"+remote.Address+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+remote.Token)
	req.Header.Set("X-Exit-ID", exit)
	req.Header.Set("X-Target", target)
	// Request.Write uses authority-form for CONNECT, so write the private endpoint explicitly.
	if _, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", path, remote.Address); err != nil {
		return nil, err
	}
	if err = req.Header.Write(conn); err != nil {
		return nil, err
	}
	if _, err = io.WriteString(conn, "\r\n"); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("remote rejected tunnel: HTTP %d", resp.StatusCode)
	}
	conn.SetDeadline(time.Time{})
	success = true
	return &bufferedConn{conn, reader}, nil
}

func serveSOCKS(ctx context.Context, l net.Listener, r Remote, exit string) {
	slots := make(chan struct{}, 4096)
	var wg sync.WaitGroup
	defer wg.Wait()
	go func() { <-ctx.Done(); l.Close() }()
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		wg.Add(1)
		go func() { defer wg.Done(); defer func() { <-slots }(); handleSOCKS(conn, r, exit) }()
	}
}
func socksReply(c net.Conn, code byte) { c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
func handleSOCKS(conn net.Conn, remote Remote, exit string) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != 5 || head[1] == 0 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	supported := false
	for _, m := range methods {
		if m == 0 {
			supported = true
		}
	}
	if !supported {
		conn.Write([]byte{5, 255})
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if req[0] != 5 || req[2] != 0 {
		socksReply(conn, 1)
		return
	}
	if req[1] != 1 && req[1] != 3 {
		socksReply(conn, 7)
		return
	}
	var host string
	switch req[3] {
	case 1, 4:
		size := 4
		if req[3] == 4 {
			size = 16
		}
		ip := make([]byte, size)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 3:
		b := make([]byte, 1)
		if _, err := io.ReadFull(conn, b); err != nil || b[0] == 0 {
			return
		}
		domain := make([]byte, int(b[0]))
		if _, err := io.ReadFull(conn, domain); err != nil {
			return
		}
		host = string(domain)
		if strings.ContainsAny(host, "\r\n\x00") {
			socksReply(conn, 8)
			return
		}
	default:
		socksReply(conn, 8)
		return
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(conn, port); err != nil {
		return
	}
	if req[1] == 3 {
		serveUDPAssociation(conn, remote, exit, host, int(port[0])<<8|int(port[1]))
		return
	}
	target := net.JoinHostPort(host, fmt.Sprint(int(port[0])<<8|int(port[1])))
	tunnel, err := openTunnel(remote, exit, target)
	if err != nil {
		socksReply(conn, 5)
		log.Printf("tunnel failed remote=%s exit=%s: %v", remote.Name, exit, err)
		return
	}
	defer tunnel.Close()
	conn.SetDeadline(time.Time{})
	socksReply(conn, 0)
	relay(conn, tunnel)
}
