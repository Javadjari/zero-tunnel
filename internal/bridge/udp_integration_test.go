package bridge

import (
 "bytes"
 "io"
 "net"
 "testing"
 "time"
)

func TestUDPAssociateEndToEnd(t *testing.T) {
 remote, stop := testForeign(t)
 defer stop()
 udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
 if err != nil { t.Fatal(err) }
 defer udp.Close()
 go func() {
  buf := make([]byte, 2048)
  for {
   n, addr, err := udp.ReadFromUDP(buf)
   if err != nil { return }
   udp.WriteToUDP(buf[:n], addr)
  }
 }()
 listener, err := net.Listen("tcp", "127.0.0.1:0")
 if err != nil { t.Fatal(err) }
 defer listener.Close()
 go func() {
  conn, err := listener.Accept()
  if err == nil { handleSOCKS(conn, remote, "one") }
 }()
 control, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
 if err != nil { t.Fatal(err) }
 defer control.Close()
 control.SetDeadline(time.Now().Add(10*time.Second))
 control.Write([]byte{5,1,0})
 greeting := make([]byte,2)
 if _,err=io.ReadFull(control,greeting);err!=nil || !bytes.Equal(greeting,[]byte{5,0}){t.Fatalf("greeting %v %v",greeting,err)}
 control.Write([]byte{5,3,0,1,0,0,0,0,0,0})
 reply := make([]byte,10)
 if _,err=io.ReadFull(control,reply);err!=nil || reply[1]!=0 {t.Fatalf("associate %v %v",reply,err)}
 relay := &net.UDPAddr{IP:net.IP(reply[4:8]),Port:int(reply[8])<<8|int(reply[9])}
 client,err:=net.DialUDP("udp",nil,relay)
 if err!=nil{t.Fatal(err)}
 defer client.Close()
 client.SetDeadline(time.Now().Add(10*time.Second))
 packet,err:=encodeSOCKSUDPDatagram(udp.LocalAddr().String(),[]byte("poolbridge-udp"))
 if err!=nil{t.Fatal(err)}
 if _,err=client.Write(packet);err!=nil{t.Fatal(err)}
 buf:=make([]byte,2048)
 n,err:=client.Read(buf)
 if err!=nil{t.Fatal(err)}
 parsed,err:=parseSOCKSUDPDatagram(buf[:n])
 if err!=nil || string(parsed.Payload)!="poolbridge-udp"{t.Fatalf("response %v %v",parsed,err)}
}
