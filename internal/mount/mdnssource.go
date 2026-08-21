package mount

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Skills03/universal-computer/internal/mdns"
	"github.com/Skills03/universal-computer/internal/registry"
)

// mdnssource discovers node agents via mDNS and feeds them as registry
// events. Used when no registry is configured: the LAN is the registry.
func mdnssource(ctx context.Context, ev chan<- registry.Event) {
	t := time.NewTicker(4 * time.Second)
	defer t.Stop()
	seen := map[string]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		entries, err := mdns.Browse(3 * time.Second)
		if err != nil {
			continue
		}
		current := map[string]bool{}
		for _, e := range entries {
			name := strings.ReplaceAll(e.Instance, `\@`, "@")
			txt := map[string]string{}
			for _, kv := range e.Text {
				if i := strings.IndexByte(kv, '='); i >= 0 {
					txt[kv[:i]] = kv[i+1:]
				}
			}
			if txt["pubkey"] == "" {
				continue
			}
			addr := fmt.Sprintf("%s:%d", e.AddrIPv4, e.Port)
			current[name] = true
			if !seen[name] {
				ev <- registry.Event{Add: true, Entry: registry.Entry{
					Name: name, Addr: addr, Pubkey: txt["pubkey"],
				}}
			}
		}
		for name := range seen {
			if !current[name] {
				ev <- registry.Event{Entry: registry.Entry{Name: name}}
			}
		}
		seen = current
	}
}
