package mdns

import (
	"testing"
	"time"
)

// TestPublishBrowse verifies that a published service is visible to Browse
// on the local network interface. mDNS multicast must be reachable on the
// machine running the tests.
func TestPublishBrowse(t *testing.T) {
	server, err := Publish("c9-test-node", 5666, []string{"pubkey=test"})
	if err != nil {
		t.Skipf("mDNS unavailable: %v", err)
	}
	defer server.Shutdown()

	entries, err := Browse(6 * time.Second)
	if err != nil {
		t.Skipf("mDNS browse unavailable: %v", err)
	}
	for _, e := range entries {
		if e.Instance == "c9-test-node" && e.Port == 5666 {
			return
		}
	}
	t.Fatalf("published service not found: %+v", entries)
}
