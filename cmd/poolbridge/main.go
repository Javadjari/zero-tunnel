package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"poolbridge/internal/bridge"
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
