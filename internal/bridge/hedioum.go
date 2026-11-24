package bridge

// Hedioum is a separate, official process. Communicate through its standard
// loopback SOCKS5 interface; each foreign instance binds a distinct source IP.
import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

func openHedioum(remote Remote, exit, target string) (net.Conn, error) {
	address, ok := remote.SocksExits[exit]
	if !ok {
		return nil, errors.New("Hedioum exit unavailable; reselect Hedioum to synchronize exits")
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || len(host) == 0 || len(host) > 255 {
		return nil, errors.New("invalid target")
	}
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			conn.Close()
		}
	}()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err = conn.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	greeting := make([]byte, 2)
	if _, err = io.ReadFull(conn, greeting); err != nil {
		return nil, err
	}
	if greeting[0] != 5 || greeting[1] != 0 {
		return nil, errors.New("Hedioum SOCKS authentication method rejected")
	}
	request := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			request = append(request, 1)
			request = append(request, v4...)
		} else {
			request = append(request, 4)
			request = append(request, ip.To16()...)
		}
	} else {
		request = append(request, 3, byte(len(host)))
		request = append(request, []byte(host)...)
	}
	request = append(request, byte(port>>8), byte(port))
	if _, err = conn.Write(request); err != nil {
		return nil, err
	}
	reply := make([]byte, 4)
	if _, err = io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	if reply[0] != 5 || reply[2] != 0 || reply[1] != 0 {
		return nil, fmt.Errorf("Hedioum rejected connection: SOCKS code %d", reply[1])
	}
	size := 0
	switch reply[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		b := []byte{0}
		if _, err = io.ReadFull(conn, b); err != nil {
			return nil, err
		}
		size = int(b[0])
	default:
		return nil, errors.New("invalid Hedioum SOCKS reply")
	}
	if _, err = io.ReadFull(conn, make([]byte, size+2)); err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	success = true
	return conn, nil
}
