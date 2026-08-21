package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"

	"github.com/Skills03/universal-computer/internal/identity"
	"github.com/Skills03/universal-computer/internal/nine"
	"github.com/Skills03/universal-computer/internal/registry"
	"github.com/Skills03/universal-computer/internal/trust"
)

func runRegistry(args []string) error {
	fs := flag.NewFlagSet("registry", flag.ExitOnError)
	listen := fs.String("listen", "0.0.0.0", "listen address")
	port := fs.Int("port", 5642, "9P listen port")
	fs.Parse(args)

	// a registry needs an identity for its TLS certificate
	id, err := identity.Load()
	if err != nil {
		id, err = identity.Generate(true)
		if err != nil {
			return err
		}
		log.Printf("created registry identity %s", id.Name)
	}

	root := registry.NewTree(regStateDir())
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", *listen, *port))
	if err != nil {
		return err
	}
	tlsLn, err := trust.ListenTLS(ln, id)
	if err != nil {
		return err
	}
	log.Printf("registry serving over TLS on %s (key %s)", ln.Addr(), id.Fingerprint())

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	go func() {
		<-stop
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

// regStateDir is where registry state (pool definitions) persists.
func regStateDir() string {
	return filepath.Join(identity.Home(), ".c9", "reg")
}
