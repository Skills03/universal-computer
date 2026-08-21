package registry

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Skills03/universal-computer/internal/identity"
	"github.com/Skills03/universal-computer/internal/trust"

	"9fans.net/go/plan9"

	"github.com/Skills03/universal-computer/internal/nine"
	"github.com/Skills03/universal-computer/internal/pool"
)

func serveRegistry(t *testing.T, root *nine.Dir) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	regID := &identity.Identity{User: "reg", Machine: "m", Name: "reg", Key: key}
	tlsLn, err := trust.ListenTLS(ln, regID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tlsLn.Close() })
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				nine.Serve(conn, root)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestRegisterListRoundTrip(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	addr := serveRegistry(t, NewTree(""))

	entries := []Entry{
		{Name: "sanjeev@box", Addr: "10.0.0.1:564", Pubkey: "pk1", Specs: `{"cores":8}`},
		{Name: "rishabh@box", Addr: "10.0.0.2:564", Pubkey: "pk2", Specs: `{"cores":4}`},
	}
	for _, e := range entries {
		if err := RegisterOnce(addr, e.Name, e.Pubkey, e.Specs, e.Addr); err != nil {
			t.Fatalf("register %s: %v", e.Name, err)
		}
	}
	got, err := List(addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d entries", len(got))
	}
	byName := map[string]Entry{}
	for _, e := range got {
		byName[e.Name] = e
	}
	for _, want := range entries {
		g := byName[want.Name]
		if g.Addr != want.Addr || g.Pubkey != want.Pubkey || g.Specs != want.Specs {
			t.Fatalf("%s = %+v", want.Name, g)
		}
	}
}

func TestSweepExpiresEntries(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	root := NewTree("")
	addr := serveRegistry(t, root)
	if err := RegisterOnce(addr, "sanjeev@box", "pk", "{}", "10.0.0.1:564"); err != nil {
		t.Fatal(err)
	}
	nodes, err := root.Lookup("nodes")
	if err != nil {
		t.Fatal(err)
	}
	if got := len(nodes.(*nine.Dir).List()); got != 1 {
		t.Fatalf("nodes = %d", got)
	}
	// backdate the heartbeat past the TTL
	fsys, err := trust.DialReg(addr)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := fsys.Open("nodes/sanjeev@box/hb", plan9.OWRITE|plan9.OTRUNC)
	if err != nil {
		t.Fatal(err)
	}
	old := strconv.FormatInt(time.Now().Add(-2*TTL).Unix(), 10)
	if _, err := hb.Write([]byte(old)); err != nil {
		t.Fatal(err)
	}
	hb.Close()
	fsys.Close()

	// a direct sweep removes it without waiting for the ticker
	nodesDir, _ := root.Lookup("nodes")
	sweepOnce(nodesDir.(*nine.Dir))
	if got := len(nodesDir.(*nine.Dir).List()); got != 0 {
		t.Fatalf("expired node not swept: %d", got)
	}
	if entries, err := List(addr); err != nil || len(entries) != 0 {
		t.Fatalf("List after sweep = %+v, %v", entries, err)
	}
}

func TestWriteListPools(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	addr := serveRegistry(t, NewTree(""))
	def := &pool.Def{
		Name:    "ml",
		Owner:   "rishabh@box",
		Seq:     3,
		Members: []string{"rishabh@box", "sanjeev@box"},
		Policy:  pool.PolicyOpen,
		Sig:     []byte{1, 2, 3},
	}
	if err := WritePool(addr, def); err != nil {
		t.Fatal(err)
	}
	// update bumps seq
	def.Seq = 4
	def.Members = []string{"rishabh@box"}
	if err := WritePool(addr, def); err != nil {
		t.Fatal(err)
	}
	got, err := ListPools(addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("pools = %+v", got)
	}
	g := got[0]
	if g.Name != "ml" || g.Owner != "rishabh@box" || g.Seq != 4 ||
		g.Policy != pool.PolicyOpen || len(g.Members) != 1 || g.Members[0] != "rishabh@box" {
		t.Fatalf("pool = %+v", g)
	}
	if !strings.Contains(strings.Join(g.Members, ","), "rishabh@box") {
		t.Fatal("members lost")
	}
}

func TestPoolPersistence(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	stateDir := t.TempDir()
	addr := serveRegistry(t, NewTree(stateDir))
	def := &pool.Def{
		Name:    "ml",
		Owner:   "rishabh@box",
		Seq:     2,
		Members: []string{"rishabh@box", "sanjeev@box"},
		Policy:  pool.PolicyOpen,
		Sig:     []byte{9, 9, 9},
	}
	if err := WritePool(addr, def); err != nil {
		t.Fatal(err)
	}
	// a brand new tree over the same state dir restores the pool
	addr2 := serveRegistry(t, NewTree(stateDir))
	got, err := ListPools(addr2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "ml" || got[0].Seq != 2 ||
		len(got[0].Members) != 2 {
		t.Fatalf("restored pools = %+v", got)
	}
}
