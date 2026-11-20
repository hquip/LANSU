// c2-lab starts synthetic loopback fixtures; it never inspects or executes on a host.
package main

import (
	"flag"
	"fmt"
	"lansu/c2lab"
	"log"
	"net"
	"net/http"
	"time"
)

func main() {
	address := flag.String("listen", "127.0.0.1:18881", "loopback fixture listener")
	flag.Parse()
	host, _, e := net.SplitHostPort(*address)
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		log.Fatal("fixture requires a literal loopback IP")
	}
	listener, e := net.Listen("tcp", *address)
	if e != nil {
		log.Fatal("fixture listener unavailable")
	}
	fixture := c2lab.NewSimulator()
	_ = fixture.Register("demo-webshell-1", "本地模拟WebShell会话")
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			fixture.Heartbeat("demo-webshell-1")
		}
	}()
	fmt.Printf("Local simulation only: http://%s\n", listener.Addr())
	server := &http.Server{Handler: fixture, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second}
	log.Fatal(server.Serve(listener))
}
