// Package mdns publishes and browses c9 services on the local network.
package mdns

import (
	"context"
	"time"

	"github.com/grandcat/zeroconf"
)

// ServiceName is the mDNS service type for node agents.
const ServiceName = "_c9._tcp"

// Server is a running mDNS publication.
type Server = zeroconf.Server

// Entry is one discovered c9 service.
type Entry = zeroconf.ServiceEntry

// Publish announces instance on ServiceName at port with the given TXT records.
func Publish(instance string, port int, txt []string) (*Server, error) {
	return zeroconf.Register(instance, ServiceName, "local.", port, txt, nil)
}

// Browse collects ServiceName entries for up to timeout.
func Browse(timeout time.Duration) ([]Entry, error) {
	resolver, err := zeroconf.NewResolver(nil)
	if err != nil {
		return nil, err
	}
	entries := make(chan *zeroconf.ServiceEntry, 16)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := resolver.Browse(ctx, ServiceName, "local.", entries); err != nil {
		return nil, err
	}
	var out []Entry
	for {
		select {
		case e := <-entries:
			out = append(out, *e)
		case <-ctx.Done():
			return out, nil
		}
	}
}
