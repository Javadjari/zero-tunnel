package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"poolbridge/internal/bridge"
	"strconv"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: poolbridge-core serve|check|cert|version")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	config := fs.String("config", "/etc/poolbridge/config.json", "config file")
	dir := fs.String("dir", "/etc/poolbridge", "certificate directory")
	fs.Parse(os.Args[2:])
	var err error
	switch os.Args[1] {
	case "ssh-material":
		err = bridge.SSHMaterial(os.Stdin, os.Stdout)
	case "ssh-info":
		var c bridge.Config
		c, err = bridge.LoadConfig(*config)
		if err == nil && c.Role != "foreign" {
			err = fmt.Errorf("foreign server required")
		}
		if err == nil {
			var certificate tls.Certificate
			certificate, err = tls.LoadX509KeyPair(c.Cert, c.Key)
			if err == nil {
				hash := sha256.Sum256(certificate.Certificate[0])
				_, port, _ := net.SplitHostPort(c.Listen)
				p, _ := strconv.Atoi(port)
				err = json.NewEncoder(os.Stdout).Encode(map[string]interface{}{"tls_port": p, "fingerprint": hex.EncodeToString(hash[:]), "hysteria_ports": c.HysteriaPorts})
			}
		}
	case "version":
		fmt.Println(version)
	case "cert":
		err = bridge.GenerateCertificate(*dir)
	case "check":
		_, err = bridge.LoadConfig(*config)
	case "serve":
		var c bridge.Config
		c, err = bridge.LoadConfig(*config)
		if err == nil {
			err = bridge.Run(c)
		}
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Fatal(err)
	}
}
