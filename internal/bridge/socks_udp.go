package bridge

import (
    "encoding/binary"
    "errors"
    "fmt"
    "net"
)

// SOCKS5 UDP datagrams (RFC 1928). FRAG != 0 is deliberately unsupported.
// This codec is not yet wired into a UDP ASSOCIATE listener.
const maxSOCKSUDPPayload = 65507

type socksUDPDatagram struct {
    Target string
    Payload []byte
}

func parseSOCKSUDPDatagram(packet []byte) (socksUDPDatagram, error) {
    var out socksUDPDatagram
    if len(packet) < 10 || packet[0] != 0 || packet[1] != 0 {
        return out, errors.New("invalid SOCKS UDP header")
    }
    if packet[2] != 0 {
        return out, errors.New("SOCKS UDP fragmentation unsupported")
    }
    index := 4
    var host string
    switch packet[3] {
    case 1:
        if len(packet) < index+4+2 { return out, errors.New("short IPv4 datagram") }
        host = net.IP(packet[index:index+4]).String()
        index += 4
    case 4:
        if len(packet) < index+16+2 { return out, errors.New("short IPv6 datagram") }
        host = net.IP(packet[index:index+16]).String()
        index += 16
    case 3:
        if len(packet) < index+1 { return out, errors.New("short domain length") }
        size := int(packet[index]); index++
        if size == 0 || len(packet) < index+size+2 { return out, errors.New("invalid domain datagram") }
        name := packet[index:index+size]
        for _, c := range name {
            if c <= 32 || c >= 127 { return out, errors.New("invalid domain bytes") }
        }
        host = string(name)
        index += size
    default:
        return out, errors.New("unsupported SOCKS UDP address type")
    }
    port := binary.BigEndian.Uint16(packet[index:index+2])
    if port == 0 { return out, errors.New("invalid SOCKS UDP destination port") }
    index += 2
    if len(packet)-index > maxSOCKSUDPPayload { return out, errors.New("SOCKS UDP payload too large") }
    out.Target = net.JoinHostPort(host, fmt.Sprint(port))
    out.Payload = append([]byte(nil), packet[index:]...)
    return out, nil
}

func encodeSOCKSUDPDatagram(target string, payload []byte) ([]byte, error) {
    if len(payload) > maxSOCKSUDPPayload { return nil, errors.New("SOCKS UDP payload too large") }
    host, portText, err := net.SplitHostPort(target)
    if err != nil { return nil, err }
    port, err := net.LookupPort("udp", portText)
    if err != nil || port < 1 || port > 65535 { return nil, errors.New("invalid SOCKS UDP port") }
    out := []byte{0, 0, 0}
    if ip := net.ParseIP(host); ip != nil {
        if v4 := ip.To4(); v4 != nil { out = append(out, 1); out = append(out, v4...) } else {
            out = append(out, 4); out = append(out, ip.To16()...)
        }
    } else {
        if len(host) == 0 || len(host) > 255 { return nil, errors.New("invalid SOCKS UDP domain length") }
        for i := 0; i < len(host); i++ {
            if host[i] <= 32 || host[i] >= 127 { return nil, errors.New("invalid SOCKS UDP domain") }
        }
        out = append(out, 3, byte(len(host)))
        out = append(out, host...)
    }
    out = append(out, byte(port>>8), byte(port))
    out = append(out, payload...)
    return out, nil
}
