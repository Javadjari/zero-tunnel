package bridge

import (
 "context"
 "encoding/binary"
 "io"
 "net"
 "net/http"
 "strconv"
 "time"
)

// serveForeignUDP is called only after foreignHandler verifies the bearer.
// Each CONNECT is restricted to one vetted destination and one selected exit.
func serveForeignUDP(w http.ResponseWriter,r *http.Request,c Config){
 var source net.IP
 for _,e:=range c.Exits {if e.ID==r.Header.Get("X-Exit-ID"){source=net.ParseIP(e.IP);break}}
 if source==nil {http.Error(w,"unknown exit",404);return}
 target:=r.Header.Get("X-Target")
 host,portText,err:=net.SplitHostPort(target)
 if err!=nil || validAddr(target,false)!=nil {http.Error(w,"invalid destination",400);return}
 port,err:=strconv.Atoi(portText)
 if err!=nil || port<1 || port>65535 {http.Error(w,"invalid port",400);return}
 ctx,cancel:=context.WithTimeout(r.Context(),10*time.Second)
 defer cancel()
 ips,err:=net.DefaultResolver.LookupIPAddr(ctx,host)
 if err!=nil {http.Error(w,"DNS failed",502);return}
 var destination *net.UDPAddr
 for _,item:=range ips {
  if (item.IP.To4()!=nil)==(source.To4()!=nil) && (c.AllowPrivate || !blockedIP(item.IP)){
   destination=&net.UDPAddr{IP:item.IP,Port:port};break
  }
 }
 if destination==nil {http.Error(w,"destination blocked",403);return}
 udp,err:=net.DialUDP("udp",&net.UDPAddr{IP:source},destination)
 if err!=nil {http.Error(w,"UDP dial failed",502);return}
 defer udp.Close()
 hijacker,ok:=w.(http.Hijacker)
 if !ok {http.Error(w,"unsupported transport",500);return}
 conn,rw,err:=hijacker.Hijack()
 if err!=nil{return}
 defer conn.Close()
 if _,err=rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n");err!=nil{return}
 if rw.Flush()!=nil{return}
 conn.SetDeadline(time.Now().Add(12*time.Second))
 udp.SetDeadline(time.Now().Add(10*time.Second))
 var size uint16
 if binary.Read(rw.Reader,binary.BigEndian,&size)!=nil{return}
 if size==0 || int(size)>maxSOCKSUDPPayload{return}
 payload:=make([]byte,int(size))
 if _,err=io.ReadFull(rw.Reader,payload);err!=nil{return}
 if _,err=udp.Write(payload);err!=nil{return}
 response:=make([]byte,65507)
 n,err:=udp.Read(response)
 if err!=nil{return}
 if n>65535{return}
 if err=binary.Write(conn,binary.BigEndian,uint16(n));err!=nil{return}
 _,_=conn.Write(response[:n])
}

