package bridge

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestZeroFailedPathFailoverAndReservationRelease(t *testing.T) {
	remote, stop := testForeign(t)
	defer stop()
	target, sources := echoServer(t)
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := dead.Addr().String()
	dead.Close()
	remote.pool = newZeroPool([]string{address, remote.Address})
	conn, err := openTunnel(remote, "two", target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	payload := bytes.Repeat([]byte("zero"), 65536)
	go conn.Write(payload)
	got := make([]byte, len(payload))
	if _, err = io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) || <-sources != "127.0.0.2" {
		t.Fatal("failover changed payload or exit IP")
	}
	remote.pool.mu.Lock()
	valid := remote.pool.paths[0].active == 0 && !remote.pool.paths[0].retry.IsZero() && remote.pool.paths[1].active == 1
	remote.pool.mu.Unlock()
	if !valid {
		t.Fatal("failed path not cooled down or live stream not counted")
	}
	conn.Close()
	conn.Close()
	remote.pool.mu.Lock()
	defer remote.pool.mu.Unlock()
	if remote.pool.paths[1].active != 0 {
		t.Fatal("stream reservation leaked or double-released")
	}
}

func TestZeroConcurrentLeastLoadedAndNoBadPinFallback(t *testing.T) {
	p := newZeroPool([]string{"127.0.0.1:10001", "127.0.0.1:10002", "127.0.0.1:10003", "127.0.0.1:10004"})
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p.acquire(map[int]bool{}) < 0 {
				t.Error("no path")
			}
		}()
	}
	wg.Wait()
	for _, path := range p.paths {
		if path.active != 16 {
			t.Fatalf("unbalanced reservations: %v", p.paths)
		}
	}
	remote, stop := testForeign(t)
	defer stop()
	target, _ := echoServer(t)
	remote.pool = newZeroPool([]string{remote.Address})
	remote.Fingerprint = "0000000000000000000000000000000000000000000000000000000000000000"
	if conn, err := openTunnel(remote, "one", target); err == nil {
		conn.Close()
		t.Fatal("Zero accepted incorrect certificate pin")
	}
}
