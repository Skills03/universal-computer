package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"

	"github.com/Skills03/universal-computer/internal/agent"
	"github.com/Skills03/universal-computer/internal/identity"
	"github.com/Skills03/universal-computer/internal/mdns"
	"github.com/Skills03/universal-computer/internal/mount"
	"github.com/Skills03/universal-computer/internal/nine"
	"github.com/Skills03/universal-computer/internal/registry"
	"github.com/Skills03/universal-computer/internal/shell"
	"github.com/Skills03/universal-computer/internal/trust"
)

// login starts the whole session: identity, agent, discovery, the
// universal root, and an interactive shell. One command, then every
// computer is a folder under /.
func login(args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	port := fs.Int("port", 564, "agent listen port")
	mport := fs.Int("mport", 5641, "universal root listen port")
	listen := fs.String("listen", "0.0.0.0", "agent listen address")
	regAddr := fs.String("registry", "", "registry address (host:port); default: embed one")
	noRegistry := fs.Bool("no-registry", false, "do not run an embedded registry (pools disabled)")
	noShell := fs.Bool("no-shell", false, "start the session but do not drop into the shell")
	strictPins := fs.Bool("strict-pins", false, "require pin confirmation before first access")
	nsAddr := fs.String("ns", "", "advertised namespace address (host:port); default: first non-loopback IP")
	name := fs.String("name", "", "override the node name (the folder name others see)")
	addr := fs.String("addr", "", "advertise this address to the registry (e.g. an SSH tunnel endpoint)")
	wsDir := fs.String("ws", "", "workspace directory served at /ws (default: ~/.c9/ws)")
	runtime := fs.String("runtime", "process", "job execution backend: process or runc (linux)")
	mListen := fs.String("mlisten", "127.0.0.1", "namespace listen address (0.0.0.0 for LAN reachability)")
	fs.Parse(args)

	// identity
	id, err := identity.Load()
	if err != nil {
		id, err = identity.Generate(false)
		if err != nil {
			return err
		}
		log.Printf("created identity %s", id.Name)
	}
	if *name != "" {
		id.Name = *name
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	// registry: embed one unless told otherwise, so pools just work
	useReg := *regAddr
	if useReg == "" && !*noRegistry {
		regLn, err := net.Listen("tcp", "0.0.0.0:5642")
		if err == nil {
			regTLS, terr := trust.ListenTLS(regLn, id)
			if terr == nil {
				go serveLoop(regTLS, registry.NewTree(regStateDir()), "registry")
				useReg = "127.0.0.1:5642"
			} else {
				regLn.Close()
			}
		}
	}

	// the node agent: my machine as a folder
	root := agent.NewWithOptions(id, *port, agent.Options{Registry: useReg, Runtime: *runtime, Logf: log.Printf})
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", *listen, *port))
	if err != nil {
		return err
	}
	tlsLn, err := trust.ListenTLS(ln, id)
	if err != nil {
		return err
	}
	go serveLoop(tlsLn, root, "agent "+id.Name)
	pub, err := mdns.Publish(id.Name, *port, []string{
		"name=" + id.Name,
		"pubkey=" + id.Fingerprint(),
		"v=" + agent.Version,
	})
	if err == nil {
		defer pub.Shutdown()
	}
	if useReg != "" {
		regAddr := firstAddr(*port)
		if *addr != "" {
			regAddr = *addr
		}
		go registry.Register(ctx, useReg, id.Name, id.Fingerprint(),
			string(agent.SpecsJSON(id)), regAddr, log.Printf)
	}

	// the universal root: everyone else as folders
	m := mount.New(id, *port, useReg)
	m.SetStrictPins(*strictPins)
	if err := m.SetWorkspace(*wsDir); err != nil {
		return err
	}
	advertised := *nsAddr
	if advertised == "" {
		if ip := firstIPv4(); ip != "" {
			advertised = fmt.Sprintf("%s:%d", ip, *mport)
		}
	}
	if advertised != "" {
		m.SetNSAddr(advertised)
	}
	mln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", *mListen, *mport))
	if err != nil {
		return err
	}
	nsLn, err := trust.ListenTLS(mln, id)
	if err != nil {
		return err
	}
	go serveLoop(nsLn, m.Root(), "namespace")
	go m.Run(ctx)

	log.Printf("logged in as %s", id.Name)
	log.Printf("namespace at tcp!%s!%d", *mListen, *mport)
	if advertised != "" {
		log.Printf("namespace exported at %s", advertised)
	}
	ws := *wsDir
	if ws == "" {
		ws = "~/.c9/ws"
	}
	log.Printf("workspace at /ws (%s)", ws)
	log.Printf("ls / — computers are folders; cd into one, mkdir a pool")

	if *noShell {
		<-ctx.Done()
		return nil
	}

	// the shell: the user's window into the universal computer
	fsys, err := trust.DialNS(fmt.Sprintf("127.0.0.1:%d", *mport), id.Pub())
	if err != nil {
		return err
	}
	defer fsys.Close()
	s := shell.New(fsys, id.Name, os.Stdin, os.Stdout, os.Stderr)
	return s.Run()
}

// serveLoop accepts and serves 9P connections until the listener closes.
func serveLoop(ln net.Listener, root *nine.Dir, what string) {
	log.Printf("%s serving on %s", what, ln.Addr())
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			if err := nine.Serve(conn, root); err != nil {
				log.Printf("%s conn %s: %v", what, conn.RemoteAddr(), err)
			}
		}()
	}
}
