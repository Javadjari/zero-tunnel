package bridge

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testForeign(t *testing.T) (Remote, func()) {
	t.Helper()
	// Loopback exits and private targets are permitted only in this test handler.
	c := Config{Token: strings.Repeat("k", 40), Exits: []Exit{{ID: "one", Name: "First", IP: "127.0.0.1"}, {ID: "two", Name: "Second", IP: "127.0.0.2"}}, AllowPrivate: true}
	server := httptest.NewUnstartedServer(foreignHandler(c))
	server.EnableHTTP2 = false
	server.StartTLS()
	sum := sha256.Sum256(server.Certificate().Raw)
	return Remote{Name: "test", Address: server.Listener.Addr().String(), Token: c.Token, Fingerprint: hex.EncodeToString(sum[:])}, server.Close
}
func echoServer(t *testing.T) (string, chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	sources := make(chan string, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); sources <- c.RemoteAddr().(*net.TCPAddr).IP.String(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().String(), sources
}
func TestTLSExitSelectionAndAuth(t *testing.T) {
	remote, closeServer := testForeign(t)
	defer closeServer()
	target, sources := echoServer(t)
	for _, item := range []struct{ id, ip string }{{"one", "127.0.0.1"}, {"two", "127.0.0.2"}} {
		conn, err := openTunnel(remote, item.id, target)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		data := bytes.Repeat([]byte("payload"), 20000)
		go conn.Write(data)
		got := make([]byte, len(data))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if !bytes.Equal(got, data) {
			t.Fatal("corrupt relay payload")
		}
		if source := <-sources; source != item.ip {
			t.Fatalf("selected source %s, wanted %s", source, item.ip)
		}
	}
	bad := remote
	bad.Token = strings.Repeat("x", 40)
	if conn, err := openTunnel(bad, "one", target); err == nil {
		conn.Close()
		t.Fatal("accepted bad API key")
	}
	bad = remote
	bad.Fingerprint = strings.Repeat("0", 64)
	if conn, err := openTunnel(bad, "one", target); err == nil {
		conn.Close()
		t.Fatal("accepted bad certificate")
	}
	if conn, err := openTunnel(remote, "missing", target); err == nil {
		conn.Close()
		t.Fatal("accepted unknown exit")
	}
}
func TestSOCKSEndToEnd(t *testing.T) {
	remote, stop := testForeign(t)
	defer stop()
	target, _ := echoServer(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			handleSOCKS(c, remote, "one")
		}
	}()
	conn, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte{5, 1, 0})
	reply := make([]byte, 2)
	io.ReadFull(conn, reply)
	if !bytes.Equal(reply, []byte{5, 0}) {
		t.Fatalf("bad greeting %v", reply)
	}
	_, p, _ := net.SplitHostPort(target)
	port, _ := net.LookupPort("tcp", p)
	// Domain-form request and payload in the same packet exercise buffered data preservation.
	request := []byte{5, 1, 0, 3, 9}
	request = append(request, []byte("localhost")...)
	request = append(request, byte(port>>8), byte(port))
	request = append(request, []byte("hello")...)
	conn.Write(request)
	response := make([]byte, 10)
	if _, err := io.ReadFull(conn, response); err != nil || response[1] != 0 {
		t.Fatalf("SOCKS CONNECT failed %v %v", response, err)
	}
	payload := make([]byte, 5)
	if _, err := io.ReadFull(conn, payload); err != nil || string(payload) != "hello" {
		t.Fatalf("bad payload %q %v", payload, err)
	}
}
func TestSOCKSRejectsBindAndAuthentication(t *testing.T) {
	for _, auth := range []bool{false, true} {
		server, client := net.Pipe()
		go handleSOCKS(server, Remote{}, "one")
		client.SetDeadline(time.Now().Add(time.Second))
		method := byte(0)
		if auth {
			method = 2
		}
		client.Write([]byte{5, 1, method})
		b := make([]byte, 2)
		io.ReadFull(client, b)
		if auth {
			if b[1] != 255 {
				t.Fatal("accepted unsupported authentication")
			}
		} else {
			client.Write([]byte{5, 2, 0, 1})
			reply := make([]byte, 10)
			io.ReadFull(client, reply)
			if reply[1] != 7 {
				t.Fatal("BIND must be rejected explicitly")
			}
		}
		client.Close()
	}
}
func TestInventory(t *testing.T) {
	r, stop := testForeign(t)
	defer stop()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: PinnedTLS(r.Fingerprint)}, Timeout: time.Second}
	defer client.CloseIdleConnections()
	for _, token := range []string{r.Token, "bad"} {
		req, _ := http.NewRequest("GET", "https://"+r.Address+"/v1/exits", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if token == r.Token {
			if resp.StatusCode != 200 || !bytes.Contains(data, []byte("Second")) {
				t.Fatal(string(data))
			}
		} else if resp.StatusCode != 401 {
			t.Fatal("inventory must require authentication")
		}
	}
}
func TestBlocksPrivateTargets(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.1.1", "169.254.169.254", "100.64.0.1", "::1", "::ffff:127.0.0.1", "fc00::1", "198.18.0.1"} {
		if !blockedIP(net.ParseIP(s)) {
			t.Fatalf("not blocked: %s", s)
		}
	}
	if blockedIP(net.ParseIP("1.1.1.1")) {
		t.Fatal("public target blocked")
	}
}
func TestCertificateAndConfig(t *testing.T) {
	dir := t.TempDir()
	if err := GenerateCertificate(dir); err != nil {
		t.Fatal(err)
	}
	if err := GenerateCertificate(dir); err == nil {
		t.Fatal("must not overwrite certificate")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Certificate) != 1 {
		t.Fatal("invalid certificate")
	}
	r, stop := testForeign(t)
	defer stop()
	r.ID = "remote"
	c := Config{Role: "iran", Remotes: []Remote{r}, Mappings: []Mapping{{Listen: "0.0.0.0:10801", RemoteID: r.ID, ExitID: "one"}}}
	if c.Validate() == nil {
		t.Fatal("public SOCKS bind accepted")
	}
	c.Mappings[0].Listen = "127.0.0.1:10801"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Mappings = append(c.Mappings, c.Mappings[0])
	if c.Validate() == nil {
		t.Fatal("duplicate mapping accepted")
	}
}
func TestHalfClose(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() { c, _ := l.Accept(); defer c.Close(); io.ReadAll(c); c.Write([]byte("after-eof")) }()
	remote, stop := testForeign(t)
	defer stop()
	c, err := openTunnel(remote, "one", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("upload"))
	c.(interface{ CloseWrite() error }).CloseWrite()
	data, err := io.ReadAll(bufio.NewReader(c))
	if err != nil || string(data) != "after-eof" {
		t.Fatalf("half-close lost response: %q %v", data, err)
	}
}
