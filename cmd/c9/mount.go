package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"

	"github.com/Skills03/universal-computer/internal/identity"
	"github.com/Skills03/universal-computer/internal/mount"
	"github.com/Skills03/universal-computer/internal/nine"
)

func runMount(args []string) error {
	fs := flag.NewFlagSet("mount", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1", "listen address")
	port := fs.Int("port", 5641, "9P listen port")
	selfPort := fs.Int("self-port", 564, "port of the local node agent")
	registryAddr := fs.String("registry", "", "registry address (host:port); defaults to mDNS discovery")
	fusePoint := fs.String("fuse", "", "mount the namespace at this path via FUSE (linux)")
	nsAddr := fs.String("ns", "", "advertised namespace address for job propagation (host:port); default: first non-loopback IP")
	fs.Parse(args)

	id, err := identity.Load()
	if err != nil {
		return err
	}
	m := mount.New(id, *selfPort, *registryAddr)
	if *nsAddr != "" {
		m.SetNSAddr(*nsAddr)
	} else if ip := firstIPv4(); ip != "" {
		m.SetNSAddr(fmt.Sprintf("%s:%d", ip, *port))
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", *listen, *port))
	if err != nil {
		return err
	}
	log.Printf("universal root serving on tcp!%s!%d (mount it at /)", *listen, *port)
	if m.NSExport() != "" {
		log.Printf("namespace exported at %s", m.NSExport())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	go m.Run(ctx)
	if *fusePoint != "" {
		if err := fuseMount(m.Root(), *fusePoint); err != nil {
			return err
		}
		log.Printf("namespace mounted at %s", *fusePoint)
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			return nil
		}
		go func() {
			defer conn.Close()
			if err := nine.Serve(conn, m.Root()); err != nil {
				log.Printf("conn %s: %v", conn.RemoteAddr(), err)
			}
		}()
	}
}

// firstIPv4 returns the first non-loopback IPv4 address.
func firstIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range as {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				return ipn.IP.String()
			}
		}
	}
	return ""
}
