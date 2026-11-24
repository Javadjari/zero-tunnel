package bridge

// Zero schedules new streams across independent, warm OpenSSH connections.
// SSH owns encryption and channel multiplexing; this layer invents no cipher.
import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

type zeroPath struct {
	address string
	active  int
	retry   time.Time
}

type remoteTunnelError struct{ status int }
type tunnelResponseError struct{ error }

func (e remoteTunnelError) Error() string {
	return fmt.Sprintf("remote rejected tunnel: HTTP %d", e.status)
}

type zeroPool struct {
	mu     sync.Mutex
	paths  []zeroPath
	cursor int
}

func newZeroPool(addresses []string) *zeroPool {
	p := &zeroPool{}
	for _, address := range addresses {
		p.paths = append(p.paths, zeroPath{address: address})
	}
	return p
}
func (p *zeroPool) acquire(tried map[int]bool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	best := -1
	for offset := range p.paths {
		i := (p.cursor + offset) % len(p.paths)
		if tried[i] || time.Now().Before(p.paths[i].retry) {
			continue
		}
		if best < 0 || p.paths[i].active < p.paths[best].active {
			best = i
		}
	}
	if best >= 0 {
		p.paths[best].active++
		p.cursor = (best + 1) % len(p.paths)
	}
	return best
}
func (p *zeroPool) release(i int, failed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.paths[i].active--
	if failed {
		p.paths[i].retry = time.Now().Add(5 * time.Second)
	}
}

type zeroConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *zeroConn) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }
func (c *zeroConn) CloseWrite() error {
	if h, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return h.CloseWrite()
	}
	return c.Close()
}
func (p *zeroPool) open(remote Remote, exit, target string) (net.Conn, error) {
	tried := map[int]bool{}
	var last error
	deadline := time.Now().Add(12 * time.Second)
	for len(tried) < len(p.paths) && time.Now().Before(deadline) {
		i := p.acquire(tried)
		if i < 0 {
			break
		}
		tried[i] = true
		candidate := remote
		candidate.Address = p.paths[i].address
		candidate.pool = nil
		timeout := time.Until(deadline)
		if timeout > 4*time.Second {
			timeout = 4 * time.Second
		}
		conn, err := openSingleTunnel(candidate, exit, target, timeout)
		if err == nil {
			return &zeroConn{Conn: conn, release: func() { p.release(i, false) }}, nil
		}
		if _, rejected := err.(remoteTunnelError); rejected {
			// A refused target, unknown exit or denied API key is not a broken
			// carrier. Never retry a destination rejection on every pool path.
			p.release(i, false)
			return nil, err
		}
		if _, waitingForDestination := err.(tunnelResponseError); waitingForDestination {
			// A target that takes too long to accept must not poison a healthy
			// carrier. Independent API probes decide carrier availability.
			p.release(i, false)
			return nil, err
		}
		p.release(i, true)
		last = err
	}
	if last == nil {
		last = fmt.Errorf("all paths are cooling down; inspect poolbridge-link services")
	}
	return nil, fmt.Errorf("Zero pool unavailable: %w", last)
}

// Probe through the authenticated forwarding path. A listening local socket is
// insufficient: QUIC/SSH may accept locally while the foreign side is offline.
func (p *zeroPool) monitor(ctx context.Context, remote Remote) {
	probe := func(i int) {
		transport := &http.Transport{TLSClientConfig: PinnedTLS(remote.Fingerprint), DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, "GET", "https://"+p.paths[i].address+"/v1/exits", nil)
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+remote.Token)
		resp, err := client.Do(req)
		healthy := err == nil && resp.StatusCode == 200
		if resp != nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
		}
		p.mu.Lock()
		if healthy {
			p.paths[i].retry = time.Time{}
		} else {
			p.paths[i].retry = time.Now().Add(5 * time.Second)
		}
		p.mu.Unlock()
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		var wg sync.WaitGroup
		for i := range p.paths {
			wg.Add(1)
			go func(i int) { defer wg.Done(); probe(i) }(i)
		}
		wg.Wait()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
