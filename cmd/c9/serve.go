package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"

	"github.com/Skills03/universal-computer/internal/agent"
	"github.com/Skills03/universal-computer/internal/identity"
	"github.com/Skills03/universal-computer/internal/mdns"
	"github.com/Skills03/universal-computer/internal/nine"
	"github.com/Skills03/universal-computer/internal/registry"
	"github.com/Skills03/universal-computer/internal/trust"
)

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	port := fs.Int("port", 564, "9P listen port")
	listen := fs.String("listen", "0.0.0.0", "listen address")
	registryAddr := fs.String("registry", "", "registry address to heartbeat into (host:port)")
	runtime := fs.String("runtime", "process", "job execution backend: process or runc (linux)")
	name := fs.String("name", "", "override the node name (the folder name others see)")
	addr := fs.String("addr", "", "advertise this address to the registry (e.g. an SSH tunnel endpoint)")
	noMdns := fs.Bool("no-mdns", false, "do not publish mDNS presence")
	fs.Parse(args)

	id, err := identity.Load()
	if err != nil {
		return err
	}
	if *name != "" {
		id.Name = *name
	}
	root := agent.NewWithOptions(id, *port, agent.Options{Registry: *registryAddr, Runtime: *runtime, Logf: log.Printf})

	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", *listen, *port))
	if err != nil {
		return err
	}
	tlsLn, err := trust.ListenTLS(ln, id)
	if err != nil {
		return err
	}
	log.Printf("%s serving 9P over TLS on %s", id.Name, ln.Addr())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var pub *mdns.Server
	if !*noMdns {
		pub, err = mdns.Publish(id.Name, *port, []string{
			"name=" + id.Name,
			"pubkey=" + id.Fingerprint(),
			"v=" + agent.Version,
		})
		if err != nil {
			return err
		}
		defer pub.Shutdown()
		log.Printf("published mDNS presence as %s", id.Name)
	}

	if *registryAddr != "" {
		regAddr := firstAddr(*port)
		if *addr != "" {
			regAddr = *addr
		}
		go registry.Register(ctx, *registryAddr, id.Name, id.Fingerprint(),
			string(agent.SpecsJSON(id)), regAddr, log.Printf)
	}

	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		conn, err := tlsLn.Accept()
		if err != nil {
			return nil
		}
		go func() {
			defer conn.Close()
			if err := nine.Serve(conn, root); err != nil {
				log.Printf("conn %s: %v", conn.RemoteAddr(), err)
			}
		}()
	}
}

// firstAddr returns one dialable address for the node: the first non-loopback
// IPv4 in host:port form, else loopback.
func firstAddr(port int) string {
	for _, l := range strings.Split(agent.Addrs(port), "\n") {
		parts := strings.Split(l, "!")
		if len(parts) == 3 && parts[0] == "tcp" && parts[1] != "127.0.0.1" {
			return fmt.Sprintf("%s:%d", parts[1], port)
		}
	}
	return fmt.Sprintf("127.0.0.1:%d", port)
}
