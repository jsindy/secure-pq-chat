package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/types/key"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: derp-fixture cert.pem key.pem")
		os.Exit(2)
	}
	d := derpserver.New(key.NewNode(), func(string, ...any) {})
	defer d.Close()
	m := http.NewServeMux()
	m.Handle("/derp", derpserver.Handler(d))
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		panic(e)
	}
	server := &http.Server{Handler: m, ReadHeaderTimeout: 3 * time.Second, MaxHeaderBytes: 8192}
	fmt.Println(ln.Addr())
	if e = server.ServeTLS(ln, os.Args[1], os.Args[2]); e != nil && e != http.ErrServerClosed {
		panic(e)
	}
}
