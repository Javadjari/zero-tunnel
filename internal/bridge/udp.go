package bridge

import (
    "bytes"
    "encoding/binary"
    "io"
    "net"
    "strconv"
    "sync"
    "time"
)

const udpIdle = 90 * time.Second
const maxDatagram = 65507

// Bound the number of sockets and buffers across all local listeners.
var udpAssociations = make(chan struct{}, 64)
var udpForeignSessions = make(chan struct{}, 256)

func readDatagram(r io.Reader, buffer []byte) ([]byte, error) {
    var size uint16
    if err := binary.Read(r, binary.BigEndian, &size); err != nil { return nil, err }
    if int(size) > len(buffer) { return nil, io.ErrShortBuffer }
    _, err := io.ReadFull(r, buffer[:size])
    return buffer[:size], err
}

func writeDatagram(w io.Writer, data []byte) error {
    if len(data) > maxDatagram { return io.ErrShortBuffer }
    var size [2]byte
    binary.BigEndian.PutUint16(size[:], uint16(len(data)))
    if _, err := w.Write(size[:]); err != nil { return err }
    _, err := w.Write(data)
    return err
}

// The foreign UDP socket is connected to one vetted destination, preserving
// datagram boundaries and the chosen exit IP (including its source port).
func relayDatagrams(stream, socket net.Conn) {
    defer stream.Close()
    defer socket.Close()
    done := make(chan struct{}, 2)
    touch := func() { deadline := time.Now().Add(udpIdle); stream.SetDeadline(deadline); socket.SetDeadline(deadline) }
    touch()
    go func() {
        defer func(){done <- struct{}{}}()
        buffer := make([]byte, maxDatagram)
        for { data, err := readDatagram(stream, buffer); if err != nil { return }; touch(); if _, err = socket.Write(data); err != nil { return } }
    }()
    go func() {
        defer func(){done <- struct{}{}}()
        buffer := make([]byte, maxDatagram)
        for { n, err := socket.Read(buffer); if err != nil { return }; touch(); if writeDatagram(stream, buffer[:n]) != nil { return } }
    }()
    <-done
    stream.Close()
    socket.Close()
    <-done
}

// RFC 1928 UDP header. Fragmented packets are deliberately unsupported.
func udpTarget(packet []byte) (string, []byte, []byte, bool) {
    if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 { return "", nil, nil, false }
    n := 0
    var host string
    switch packet[3] {
    case 1: n = 4
    case 4: n = 16
    case 3:
        if len(packet) < 5 || packet[4] == 0 { return "", nil, nil, false }
        n = int(packet[4])+1
    default: return "", nil, nil, false
    }
    end := 4+n+2
    if len(packet) < end { return "", nil, nil, false }
    if packet[3] == 3 { host = string(packet[5:4+n]); if bytes.ContainsAny([]byte(host), "\r\n\x00") { return "",nil,nil,false } } else { host = net.IP(packet[4:4+n]).String() }
    port := binary.BigEndian.Uint16(packet[end-2:end])
    if port == 0 { return "", nil, nil, false }
    return net.JoinHostPort(host, strconv.Itoa(int(port))), packet[:end], packet[end:], true
}

func serveUDPAssociation(control net.Conn, remote Remote, exit, host string, port int) {
    select { case udpAssociations <- struct{}{}: defer func(){ <-udpAssociations }(); default: socksReply(control, 1); return }
    tcpPeer, ok := control.RemoteAddr().(*net.TCPAddr)
    if !ok || !tcpPeer.IP.IsLoopback() { socksReply(control, 2); return }
    if ip := net.ParseIP(host); ip == nil || (!ip.IsUnspecified() && !ip.Equal(tcpPeer.IP)) { socksReply(control, 2); return }
    local := control.LocalAddr().(*net.TCPAddr).IP
    socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: local})
    if err != nil { socksReply(control, 1); return }
    defer socket.Close()
    relayAddress := socket.LocalAddr().(*net.UDPAddr)
    reply := []byte{5,0,0,4}
    if ip := local.To4(); ip != nil { reply[3] = 1; reply = append(reply, ip...) } else { reply = append(reply, local.To16()...) }
    reply = append(reply, byte(relayAddress.Port>>8), byte(relayAddress.Port))
    if _, err := control.Write(reply); err != nil { return }
    control.SetDeadline(time.Time{})
    go func(){ io.Copy(io.Discard, control); socket.Close() }()
    var mu sync.Mutex
    flows := map[string]net.Conn{}
    var wg sync.WaitGroup
    defer func(){ mu.Lock(); for _, stream := range flows { stream.Close() }; mu.Unlock(); wg.Wait() }()
    packet := make([]byte, 65535)
    for {
        socket.SetReadDeadline(time.Now().Add(udpIdle))
        n, peer, err := socket.ReadFromUDP(packet)
        if err != nil { return }
        if !peer.IP.Equal(tcpPeer.IP) || (port != 0 && peer.Port != port) { continue }
        target, header, data, valid := udpTarget(packet[:n])
        if !valid { continue }
        // Lock an unspecified client port to its first valid datagram.
        if port == 0 { port = peer.Port }
        mu.Lock(); stream := flows[target]; count := len(flows); mu.Unlock()
        if stream == nil {
            if count >= 8 { continue }
            // Hedioum keeps a pinned SSH control forward. UDP uses that
            // forward until its native UDP implementation is migrated.
            stream, err = openTunnelPath(remote, exit, target, 5*time.Second, "/v1/udp")
            if err != nil { continue }
            mu.Lock(); flows[target] = stream; mu.Unlock()
            wg.Add(1)
            go func(stream net.Conn, target string, header []byte, peer *net.UDPAddr){
                defer wg.Done()
                defer func(){ stream.Close(); mu.Lock(); if flows[target] == stream { delete(flows,target) }; mu.Unlock() }()
                buffer := make([]byte, maxDatagram)
                for {
                    stream.SetReadDeadline(time.Now().Add(udpIdle))
                    data, err := readDatagram(stream, buffer)
                    if err != nil { return }
                    if len(header)+len(data) <= maxDatagram { if _, err = socket.WriteToUDP(append(header[:len(header):len(header)], data...), peer); err != nil { return } }
                }
            }(stream, target, append([]byte(nil), header...), peer)
        }
        stream.SetWriteDeadline(time.Now().Add(5*time.Second))
        if writeDatagram(stream, data) != nil { stream.Close() }
    }
}
