package bridge

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestHedioumAdapterPreservesDomainBufferedDataAndHalfClose(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	observed := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		greeting := make([]byte, 3)
		io.ReadFull(conn, greeting)
		conn.Write([]byte{5, 0})
		head := make([]byte, 5)
		io.ReadFull(conn, head)
		if head[3] != 3 {
			return
		}
		body := make([]byte, int(head[4])+2)
		io.ReadFull(conn, body)
		observed <- body
		conn.Write(append([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}, []byte("ready")...))
		request, _ := io.ReadAll(conn)
		conn.Write(request)
	}()
	remote := Remote{Transport: "hedioum", SocksExits: map[string]string{"one": listener.Addr().String()}}
	conn, err := openTunnel(remote, "one", "never-resolve-this.invalid:8443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 5)
	if _, err = io.ReadFull(conn, got); err != nil || string(got) != "ready" {
		t.Fatal("lost bytes after SOCKS reply", err)
	}
	body := <-observed
	if string(body[:len(body)-2]) != "never-resolve-this.invalid" || !bytes.Equal(body[len(body)-2:], []byte{32, 251}) {
		t.Fatalf("domain/port changed: %v", body)
	}
	conn.Write([]byte("half-close"))
	conn.(*net.TCPConn).CloseWrite()
	tail, err := io.ReadAll(conn)
	if err != nil || string(tail) != "half-close" {
		t.Fatal("half-close lost reply", err)
	}
	if _, err = openTunnel(remote, "missing", "example.com:443"); err == nil {
		t.Fatal("missing exit silently used a different source")
	}
}
