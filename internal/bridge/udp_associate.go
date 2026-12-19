package bridge

import (
 "bufio"
 "encoding/binary"
 "errors"
 "io"
 "net"
 "time"
)

// UDP ASSOCIATE uses one TCP control connection and a loopback-only UDP relay.
// Datagram forwarding is enabled only after a foreign authenticated UDP endpoint exists.
func handleUDPAssociate(control net.Conn, remote Remote, exit string) {
 local, ok := control.LocalAddr().(*net.TCPAddr)
 if !ok || !local.IP.IsLoopback() { socksReply(control, 1); return }
 relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP, Port: 0})
 if err != nil { socksReply(control, 1); return }
 defer relay.Close()
 addr := relay.LocalAddr().(*net.UDPAddr)
 ip := addr.IP.To4()
 if ip == nil { socksReply(control, 8); return }
 reply := append([]byte{5, 0, 0, 1}, ip...)
 reply = append(reply, byte(addr.Port>>8), byte(addr.Port))
 if _, err := control.Write(reply); err != nil { return }
 // The association is tied to the originating TCP peer and expires on control close.
 peer := control.RemoteAddr().(*net.TCPAddr).IP
 done := make(chan struct{})
 go func(){ io.Copy(io.Discard, control); close(done); relay.Close() }()
 buf := make([]byte, 65535)
 var udpPeer *net.UDPAddr
 for {
  relay.SetReadDeadline(time.Now().Add(2*time.Minute))
  n, from, err := relay.ReadFromUDP(buf)
  if err != nil { return }
  if !from.IP.Equal(peer) { continue }
  if udpPeer == nil { udpPeer = from }
  if !from.IP.Equal(udpPeer.IP) || from.Port != udpPeer.Port { continue }
  pkt, err := parseSOCKSUDPDatagram(buf[:n])
  if err != nil { continue }
  response, err := forwardUDPOnce(remote, exit, pkt.Target, pkt.Payload)
  if err != nil { continue }
  wrapped, err := encodeSOCKSUDPDatagram(pkt.Target, response)
  if err == nil { relay.WriteToUDP(wrapped, udpPeer) }
  select {case <-done: return; default:}
 }
}

// This deliberately bounds each UDP exchange. A persistent multiplexed relay
// should replace this before claiming high-throughput UDP support.
func forwardUDPOnce(remote Remote, exit, target string, payload []byte) ([]byte,error) {
 if len(payload)>maxSOCKSUDPPayload { return nil, errors.New("oversized UDP") }
 conn,err:=openSingleUDPTunnel(remote,exit,target)
 if err!=nil{return nil,err}
 defer conn.Close()
 conn.SetDeadline(time.Now().Add(8*time.Second))
 if err=binary.Write(conn,binary.BigEndian,uint16(len(payload)));err!=nil{return nil,err}
 if _,err=conn.Write(payload);err!=nil{return nil,err}
 var size uint16
 if err=binary.Read(conn,binary.BigEndian,&size);err!=nil{return nil,err}
 result:=make([]byte,int(size))
 _,err=io.ReadFull(conn,result)
 return result,err
}

func openSingleUDPTunnel(remote Remote, exit, target string)(net.Conn,error){
 // Reuse the pinned TLS and bearer-authenticated transport, but request a
 // dedicated endpoint. Hedioum needs separate carrier integration.
 if remote.Transport=="hedioum" {return nil,errors.New("UDP not yet supported over Hedioum")}
 conn,err:=net.DialTimeout("tcp",remote.Address,10*time.Second)
 if err!=nil{return nil,err}
 _=conn
 return nil,errors.New("UDP carrier endpoint not yet enabled")
}

var _ = bufio.NewReader
