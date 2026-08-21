// Package registry is the rendezvous service: a 9P tree of node entries with
// TTL-based liveness, plus the client side (heartbeat registration and
// mirroring) used by agents and the universal root.
package registry

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"9fans.net/go/plan9"
	"9fans.net/go/plan9/client"

	"github.com/Skills03/universal-computer/internal/nine"
	"github.com/Skills03/universal-computer/internal/pool"
	"github.com/Skills03/universal-computer/internal/trust"
)

const (
	// HeartbeatInterval is how often agents refresh their entry.
	HeartbeatInterval = 5 * time.Second
	// TTL is how long an entry survives without a heartbeat.
	TTL = 15 * time.Second
)

// Entry is one node's registry record.
type Entry struct {
	Name   string
	Addr   string
	Pubkey string
	Specs  string
}

// Event is a change in the mirrored node set.
type Event struct {
	Add   bool
	Entry Entry
}

// NewTree returns the registry's 9P tree with the TTL sweeper running.
// stateDir, when non-empty, persists pool definitions across restarts;
// node entries always stay ephemeral (heartbeats).
func NewTree(stateDir string) *nine.Dir {
	root := nine.NewDir(0o555)
	nodes := nine.NewDir(0o755)
	nodes.SetCreate(func(name string, perm plan9.Perm) (nine.Node, error) {
		d := nine.NewDir(0o755)
		d.Add("addr", nine.NewMutableFile("addr", 0o666))
		d.Add("pubkey", nine.NewMutableFile("pubkey", 0o666))
		d.Add("specs", nine.NewMutableFile("specs", 0o666))
		hb := nine.NewMutableFile("hb", 0o666)
		// seed the heartbeat so the sweeper never kills a fresh entry
		// before its first heartbeat lands
		hb.Write([]byte(strconv.FormatInt(time.Now().Unix(), 10)), 0)
		d.Add("hb", hb)
		return d, nil
	})
	root.AddDir("nodes", nodes)
	pools := nine.NewDir(0o755)
	pools.SetCreate(func(name string, perm plan9.Perm) (nine.Node, error) {
		return newPoolEntry(stateDir, name, nil), nil
	})
	root.AddDir("pools", pools)
	if stateDir != "" {
		loadPools(stateDir, pools)
	}
	go sweep(nodes)
	return root
}

// newPoolEntry builds a pool's directory of mutable files. When stateDir
// is set, every write persists the definition, and a pre-existing def
// fills the files.
func newPoolEntry(stateDir, name string, def *pool.Def) *nine.Dir {
	d := nine.NewDir(0o755)
	files := map[string]*nine.File{
		"owner":   nine.NewMutableFile("owner", 0o666),
		"seq":     nine.NewMutableFile("seq", 0o666),
		"members": nine.NewMutableFile("members", 0o666),
		"policy":  nine.NewMutableFile("policy", 0o666),
		"sig":     nine.NewMutableFile("sig", 0o666),
	}
	if def != nil {
		files["owner"].Write([]byte(def.Owner), 0)
		files["seq"].Write([]byte(strconv.Itoa(def.Seq)), 0)
		files["members"].Write([]byte(strings.Join(def.Members, ",")), 0)
		files["policy"].Write([]byte(def.Policy), 0)
		files["sig"].Write([]byte(base64.StdEncoding.EncodeToString(def.Sig)), 0)
	}
	if stateDir != "" {
		persist := func() {
			def := poolEntryDef(name, files)
			if def == nil {
				return
			}
			b, _ := json.MarshalIndent(def, "", "  ")
			tmp := filepath.Join(stateDir, name+".tmp")
			if os.WriteFile(tmp, b, 0o644) == nil {
				os.Rename(tmp, filepath.Join(stateDir, name+".json"))
			}
		}
		for _, f := range files {
			orig := f.Writer
			f.Writer = func(p []byte, off int64) (int, error) {
				n, err := orig(p, off)
				if err == nil {
					persist()
				}
				return n, err
			}
		}
	}
	for fname, f := range files {
		d.Add(fname, f)
	}
	return d
}

// poolEntryDef snapshots a pool directory's files into a Def.
func poolEntryDef(name string, files map[string]*nine.File) *pool.Def {
	read := func(key string) string {
		f, ok := files[key]
		if !ok {
			return ""
		}
		return strings.TrimSpace(string(f.Bytes()))
	}
	def := &pool.Def{Name: name, Members: []string{}}
	def.Owner = read("owner")
	def.Seq, _ = strconv.Atoi(read("seq"))
	for _, m := range strings.Split(read("members"), ",") {
		if m != "" {
			def.Members = append(def.Members, m)
		}
	}
	def.Policy = read("policy")
	def.Sig, _ = base64.StdEncoding.DecodeString(read("sig"))
	if def.Owner == "" || def.Seq == 0 {
		return nil
	}
	return def
}

// loadPools restores persisted pool definitions at startup.
func loadPools(stateDir string, pools *nine.Dir) {
	os.MkdirAll(stateDir, 0o755)
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(stateDir, e.Name()))
		if err != nil {
			continue
		}
		var def pool.Def
		if json.Unmarshal(b, &def) != nil || def.Name == "" {
			continue
		}
		pools.Add(def.Name, newPoolEntry(stateDir, def.Name, &def))
	}
}

func sweep(nodes *nine.Dir) {
	t := time.NewTicker(TTL / 3)
	defer t.Stop()
	for range t.C {
		sweepOnce(nodes)
	}
}

// sweepOnce removes every entry whose heartbeat is older than the TTL.
// A missing or malformed heartbeat (a torn first write) is left alone;
// the seeded hb at creation keeps fresh entries alive.
func sweepOnce(nodes *nine.Dir) int {
	now := time.Now().Unix()
	removed := 0
	for name, n := range nodes.List() {
		hb, err := n.Lookup("hb")
		if err != nil {
			nodes.Remove(name)
			removed++
			continue
		}
		f, ok := hb.(*nine.File)
		if !ok {
			continue
		}
		ts, err := strconv.ParseInt(string(f.Bytes()), 10, 64)
		if err != nil {
			continue // torn write: give the next heartbeat a chance
		}
		if now-ts > int64(TTL.Seconds()) {
			nodes.Remove(name)
			removed++
		}
	}
	return removed
}

// Register heartbeats a node's presence into a registry until ctx ends.
func Register(ctx context.Context, regAddr, name, pubkey, specs, addr string, logf func(format string, args ...any)) {
	t := time.NewTicker(HeartbeatInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := RegisterOnce(regAddr, name, pubkey, specs, addr); err != nil {
			if logf != nil {
				logf("registry %s: %v", regAddr, err)
			}
		}
	}
}

// RegisterOnce performs a single heartbeat write.
func RegisterOnce(regAddr, name, pubkey, specs, addr string) error {
	fsys, err := trust.DialReg(regAddr)
	if err != nil {
		return err
	}
	defer fsys.Close()
	nodes, err := fsys.Open("nodes", plan9.OREAD)
	if err != nil {
		return err
	}
	defer nodes.Close()
	// ensure the node entry dir exists. Per 9P, after Tcreate the fid refers
	// to the created dir, so `entry` is the node dir either way.
	entry, err := nodes.Walk(name)
	if err != nil {
		if err := nodes.Create(name, plan9.OREAD, plan9.DMDIR|0o755); err != nil {
			return err
		}
		entry = nodes
	} else {
		defer entry.Close()
	}
	files := map[string]string{
		"addr":   addr,
		"pubkey": pubkey,
		"specs":  specs,
		"hb":     strconv.FormatInt(time.Now().Unix(), 10),
	}
	for fname, content := range files {
		if err := writeFile(entry, fname, content); err != nil {
			return err
		}
	}
	return nil
}

func writeFile(parent *client.Fid, name, content string) error {
	fid, err := parent.Walk(name)
	if err != nil {
		return err
	}
	defer fid.Close()
	if err := fid.Open(plan9.OWRITE | plan9.OTRUNC); err != nil {
		return err
	}
	if _, err := fid.Write([]byte(content)); err != nil {
		return err
	}
	return nil
}

// Mirror watches a registry's node set and emits add/remove events.
// Entries are tracked by content (addr+pubkey), so a partially written
// first sighting gets re-emitted once the files fill in.
func Mirror(ctx context.Context, regAddr string, ev chan<- Event) {
	seen := map[string]string{}
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		entries, err := List(regAddr)
		if err != nil {
			continue
		}
		current := make(map[string]string, len(entries))
		for _, e := range entries {
			current[e.Name] = e.Addr + "|" + e.Pubkey
		}
		for name := range seen {
			if _, ok := current[name]; !ok {
				ev <- Event{Entry: Entry{Name: name}}
			}
		}
		for _, e := range entries {
			if sig, ok := seen[e.Name]; !ok || sig != current[e.Name] {
				ev <- Event{Add: true, Entry: e}
			}
		}
		seen = current
	}
}

// List fetches all node entries from a registry.
func List(regAddr string) ([]Entry, error) {
	fsys, err := trust.DialReg(regAddr)
	if err != nil {
		return nil, err
	}
	defer fsys.Close()
	nodes, err := fsys.Open("nodes", plan9.OREAD)
	if err != nil {
		return nil, err
	}
	defer nodes.Close()
	dirs, err := nodes.Dirreadall()
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, d := range dirs {
		if d.Mode&plan9.DMDIR == 0 {
			continue
		}
		e := Entry{Name: d.Name}
		fid, err := nodes.Walk(d.Name)
		if err != nil {
			continue
		}
		for fname, dst := range map[string]*string{
			"addr": &e.Addr, "pubkey": &e.Pubkey, "specs": &e.Specs,
		} {
			*dst, _ = readFile(fid, fname)
		}
		fid.Close()
		out = append(out, e)
	}
	return out, nil
}

func readFile(parent *client.Fid, name string) (string, error) {
	fid, err := parent.Walk(name)
	if err != nil {
		return "", err
	}
	defer fid.Close()
	if err := fid.Open(plan9.OREAD); err != nil {
		return "", err
	}
	buf := make([]byte, 64*1024)
	n, err := fid.Read(buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

// PoolEvent is a change in the mirrored pool set.
type PoolEvent struct {
	Add bool
	Def pool.Def
}

// WritePool creates or updates a pool definition in the registry.
func WritePool(regAddr string, d *pool.Def) error {
	fsys, err := trust.DialReg(regAddr)
	if err != nil {
		return err
	}
	defer fsys.Close()
	pools, err := fsys.Open("pools", plan9.OREAD)
	if err != nil {
		return err
	}
	defer pools.Close()
	entry, err := pools.Walk(d.Name)
	if err != nil {
		if err := pools.Create(d.Name, plan9.OREAD, plan9.DMDIR|0o755); err != nil {
			return err
		}
		entry = pools
	} else {
		defer entry.Close()
	}
	files := map[string]string{
		"owner":   d.Owner,
		"seq":     strconv.Itoa(d.Seq),
		"members": strings.Join(d.Members, ","),
		"policy":  d.Policy,
		"sig":     base64.StdEncoding.EncodeToString(d.Sig),
	}
	for fname, content := range files {
		if err := writeFile(entry, fname, content); err != nil {
			return err
		}
	}
	return nil
}

// ListPools fetches all pool definitions from a registry.
func ListPools(regAddr string) ([]pool.Def, error) {
	fsys, err := trust.DialReg(regAddr)
	if err != nil {
		return nil, err
	}
	defer fsys.Close()
	pools, err := fsys.Open("pools", plan9.OREAD)
	if err != nil {
		return nil, err
	}
	defer pools.Close()
	dirs, err := pools.Dirreadall()
	if err != nil {
		return nil, err
	}
	var out []pool.Def
	for _, dir := range dirs {
		if dir.Mode&plan9.DMDIR == 0 {
			continue
		}
		entry, err := pools.Walk(dir.Name)
		if err != nil {
			continue
		}
		d := pool.Def{Name: dir.Name, Members: []string{}}
		d.Owner, _ = readFile(entry, "owner")
		if seq, err := readFile(entry, "seq"); err == nil {
			d.Seq, _ = strconv.Atoi(strings.TrimSpace(seq))
		}
		if members, err := readFile(entry, "members"); err == nil {
			for _, m := range strings.Split(strings.TrimSpace(members), ",") {
				if m != "" {
					d.Members = append(d.Members, m)
				}
			}
		}
		d.Policy, _ = readFile(entry, "policy")
		if sig, err := readFile(entry, "sig"); err == nil {
			d.Sig, _ = base64.StdEncoding.DecodeString(strings.TrimSpace(sig))
		}
		entry.Close()
		if d.Owner == "" || d.Seq == 0 {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

// MirrorPools watches a registry's pool set and emits add/remove events,
// tracking the highest seq seen per pool.
func MirrorPools(ctx context.Context, regAddr string, ev chan<- PoolEvent) {
	seen := map[string]int{}
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		defs, err := ListPools(regAddr)
		if err != nil {
			continue
		}
		current := map[string]pool.Def{}
		for _, d := range defs {
			current[d.Name] = d
		}
		for name := range seen {
			if _, ok := current[name]; !ok {
				ev <- PoolEvent{Def: pool.Def{Name: name}}
			}
		}
		for name, d := range current {
			if seq, ok := seen[name]; !ok || seq != d.Seq {
				ev <- PoolEvent{Add: true, Def: d}
			}
		}
		for name, d := range current {
			seen[name] = d.Seq
		}
	}
}
