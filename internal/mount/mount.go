// Package mount builds the universal root: a 9P tree at / where nodes and
// pools are directories. Walking into a node dir dials that node and relays
// 9P traffic; unknown nodes show a pin file first (TOFU).
package mount

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"9fans.net/go/plan9"
	"9fans.net/go/plan9/client"

	"github.com/Skills03/universal-computer/internal/agent"
	"github.com/Skills03/universal-computer/internal/identity"
	"github.com/Skills03/universal-computer/internal/nine"
	"github.com/Skills03/universal-computer/internal/pool"
	"github.com/Skills03/universal-computer/internal/registry"
	"github.com/Skills03/universal-computer/internal/trust"

	wsnfs "github.com/Skills03/universal-computer/internal/fs"
)

// NodeInfo is a discovered node.
type NodeInfo struct {
	Name   string
	Addr   string
	Pubkey ed25519.PublicKey
}

// Mount is the universal root for one user.
type Mount struct {
	id       *identity.Identity
	selfPort int
	regAddr  string
	nsAddr   string
	strict   bool
	selfDir  *nine.Dir
	root     *nine.Dir
	mu       sync.Mutex
	known    map[string]NodeInfo
	conns    map[string]*conn
	pools    map[string]*poolState
	local    *localLink
	wsDir    string
}

// New creates the root tree. The local (self) node is a relay over an
// in-memory pipe to its agent tree, exactly like remote nodes — so submits,
// namespace injection, and placement treat self uniformly.
func New(id *identity.Identity, selfPort int, regAddr string) *Mount {
	m := &Mount{
		id:       id,
		selfPort: selfPort,
		regAddr:  regAddr,
		selfDir:  agent.NewWithOptions(id, selfPort, agent.Options{Registry: regAddr}),
		root:     nine.NewDir(0o755),
		known:    make(map[string]NodeInfo),
		conns:    make(map[string]*conn),
		pools:    make(map[string]*poolState),
	}
	r := newRelay(m.localLink(), NodeInfo{Name: id.Name, Pubkey: id.Pub()}, m)
	r.pinned = true // self is always trusted
	m.root.Add(id.Name, r)
	m.root.SetCreate(m.createHook)
	return m
}

// Root returns the tree to serve.
func (m *Mount) Root() *nine.Dir { return m.root }

// SetStrictPins restores the blocking TOFU behavior: unknown keys must be
// confirmed via the pin file before any access. Default is silent
// trust-on-first-use with a log line.
func (m *Mount) SetStrictPins(on bool) {
	m.mu.Lock()
	m.strict = on
	m.mu.Unlock()
}

// SetNSAddr advertises where this mount's namespace (its tree) can be
// reached by jobs on other machines, for namespace propagation.
func (m *Mount) SetNSAddr(addr string) {
	m.mu.Lock()
	m.nsAddr = addr
	m.mu.Unlock()
}

// SetWorkspace mounts the user's local workspace directory at /ws in the
// namespace: the anchor for namespace propagation. Jobs see this tree
// wherever they run. The workspace is private: only this user's own
// identity (and unauthenticated dev clients) may touch it.
func (m *Mount) SetWorkspace(dir string) error {
	if dir == "" {
		dir = filepath.Join(identity.Home(), ".c9", "ws")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	m.mu.Lock()
	m.wsDir = dir
	m.mu.Unlock()
	gate := func(user string) error {
		if user == "" || user == m.id.Name {
			return nil
		}
		return fmt.Errorf("workspace is private to %s", m.id.Name)
	}
	return m.root.Add("ws", wsnfs.New(dir, gate))
}

// NSExport returns the advertised namespace address.
func (m *Mount) NSExport() string {
	m.mu.Lock()
	addr := m.nsAddr
	m.mu.Unlock()
	return addr
}

// injectNS appends the submitter's namespace address and its identity key
// to a spec unless one is already present — jobs inherit the submitter's
// namespace by default, over a verified TLS connection.
func (m *Mount) injectNS(spec string) string {
	m.mu.Lock()
	addr := m.nsAddr
	m.mu.Unlock()
	if addr == "" || strings.Contains(spec, "ns=") {
		return spec
	}
	if !strings.HasSuffix(spec, "\n") {
		spec += "\n"
	}
	spec += "ns=" + addr + "\n"
	if !strings.Contains(spec, "nskey=") {
		spec += "nskey=" + base64.StdEncoding.EncodeToString(m.id.Pub()) + "\n"
	}
	return spec
}

// Run reconciles the tree against discovery until ctx ends.
func (m *Mount) Run(ctx context.Context) error {
	ev := make(chan registry.Event, 16)
	pev := make(chan registry.PoolEvent, 16)
	if m.regAddr != "" {
		go registry.Mirror(ctx, m.regAddr, ev)
		go registry.MirrorPools(ctx, m.regAddr, pev)
	} else {
		go mdnssource(ctx, ev)
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-ev:
			m.apply(e)
		case e := <-pev:
			m.applyPool(e)
		}
	}
}

// createHook implements `mkdir pool` at the root: creating a directory
// writes a signed pool definition into the registry.
func (m *Mount) createHook(name string, perm plan9.Perm) (nine.Node, error) {
	if m.regAddr == "" {
		return nil, fmt.Errorf("pools require a registry")
	}
	m.mu.Lock()
	_, isNode := m.known[name]
	_, isPool := m.pools[name]
	m.mu.Unlock()
	if isNode || name == m.id.Name {
		return nil, fmt.Errorf("%q is a node name", name)
	}
	if isPool {
		return nil, fmt.Errorf("%q already exists", name)
	}
	def := &pool.Def{
		Name:    name,
		Owner:   m.id.Name,
		Seq:     1,
		Members: []string{m.id.Name},
		Policy:  pool.PolicyOpen,
	}
	def.Sign(m.id.Key)
	if err := registry.WritePool(m.regAddr, def); err != nil {
		return nil, err
	}
	st := &poolState{def: *def}
	pd := newPoolDir(m, st)
	m.mu.Lock()
	m.pools[name] = st
	m.mu.Unlock()
	return pd, nil
}

func (m *Mount) apply(e registry.Event) {
	if e.Entry.Name == m.id.Name {
		return // self is the local tree
	}
	if e.Add {
		key, err := base64.StdEncoding.DecodeString(e.Entry.Pubkey)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return // cannot verify identity, skip
		}
		info := NodeInfo{Name: e.Entry.Name, Addr: e.Entry.Addr, Pubkey: ed25519.PublicKey(key)}
		if info.Addr == "" {
			return
		}
		m.mu.Lock()
		_, dup := m.known[e.Entry.Name]
		if !dup {
			m.known[e.Entry.Name] = info
		}
		m.mu.Unlock()
		if dup {
			return
		}
		m.root.Add(e.Entry.Name, newRelay(m.getConn(info), info, m))
		return
	}
	m.mu.Lock()
	_, ok := m.known[e.Entry.Name]
	if ok {
		delete(m.known, e.Entry.Name)
	}
	m.mu.Unlock()
	if ok {
		m.root.Remove(e.Entry.Name)
	}
}

// applyPool reconciles a mirrored pool definition against the tree.
func (m *Mount) applyPool(e registry.PoolEvent) {
	if !e.Add {
		m.mu.Lock()
		if _, ok := m.pools[e.Def.Name]; ok {
			delete(m.pools, e.Def.Name)
			m.root.Remove(e.Def.Name)
		}
		m.mu.Unlock()
		return
	}
	if err := m.verifyDef(&e.Def); err != nil {
		return
	}
	m.mu.Lock()
	st, ok := m.pools[e.Def.Name]
	if ok {
		if st.snapshot().Seq >= e.Def.Seq {
			m.mu.Unlock()
			return
		}
		st.update(e.Def)
		m.mu.Unlock()
		return
	}
	st = &poolState{def: e.Def}
	m.pools[e.Def.Name] = st
	if err := m.root.Add(e.Def.Name, newPoolDir(m, st)); err != nil {
		delete(m.pools, e.Def.Name)
	}
	m.mu.Unlock()
}

// verifyDef checks a pool definition's signature against the owner's key.
func (m *Mount) verifyDef(d *pool.Def) error {
	var pub ed25519.PublicKey
	if d.Owner == m.id.Name {
		pub = m.id.Pub()
	} else {
		m.mu.Lock()
		info, ok := m.known[d.Owner]
		m.mu.Unlock()
		if !ok {
			return fmt.Errorf("pool %s: owner %s unknown", d.Name, d.Owner)
		}
		pub = info.Pubkey
	}
	if !d.Verify(pub) {
		return fmt.Errorf("pool %s: bad signature", d.Name)
	}
	return nil
}

// nodeInfo returns the discovery record for a node name.
func (m *Mount) nodeInfo(name string) (NodeInfo, bool) {
	m.mu.Lock()
	info, ok := m.known[name]
	m.mu.Unlock()
	return info, ok
}

// getConn returns the shared connection for a node. The connection attaches
// to the remote agent with this mount's identity, so remote capability
// checks see who is asking.
func (m *Mount) getConn(info NodeInfo) *conn {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.conns[info.Name]; ok {
		return c
	}
	c := &conn{name: info.Name, addr: info.Addr, key: info.Pubkey, user: m.id.Name, strict: m.strict}
	m.conns[info.Name] = c
	return c
}

// nodeLink is a path to a node's 9P tree: TLS for remote nodes, an
// in-memory pipe for the local (self) node.
type nodeLink interface {
	// withFS runs one operation sequence against a fresh connection.
	// Operations are serialized per node because a 9P client connection
	// is not safe for concurrent request/response interleaving.
	withFS(func(*client.Fsys) error) error
	// detached opens an independent connection for blocking reads.
	detached() (*client.Fsys, error)
	reset()
}

// conn dials a remote node's agent. No connection is cached: every
// sequence dials fresh (a TLS handshake), which keeps parallel access
// from corrupting streams.
type conn struct {
	mu     sync.Mutex
	name   string
	addr   string
	key    ed25519.PublicKey
	user   string // this mount's identity, sent as the attach name
	strict bool
}

func (c *conn) dialFS() (*client.Fsys, error) {
	// the TOFU gate: a stored pin that conflicts always fails; a denied
	// node stays denied; an unknown key is auto-pinned unless strict
	stored, ok := trust.Pinned(c.name)
	switch {
	case ok && !stored.Equal(c.key):
		return nil, fmt.Errorf("%s: key mismatch (pin broken)", c.name)
	case !ok && trust.Denied(c.name):
		return nil, fmt.Errorf("%w: echo yes > /%s/pin to trust", trust.ErrUnpinned, c.name)
	case !ok && c.strict:
		return nil, fmt.Errorf("%w: echo yes > /%s/pin", trust.ErrUnpinned, c.name)
	case !ok:
		if err := trust.Pin(c.name, c.key); err != nil {
			return nil, err
		}
	}
	tconn, err := trust.DialTLS(c.name, c.addr, c.key)
	if err != nil {
		return nil, err
	}
	cc, err := client.NewConn(tconn)
	if err != nil {
		tconn.Close()
		return nil, err
	}
	fsys, err := cc.Attach(nil, c.user, "")
	if err != nil {
		cc.Close()
		return nil, err
	}
	return fsys, nil
}

func (c *conn) withFS(fn func(*client.Fsys) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	fsys, err := c.dialFS()
	if err != nil {
		return err
	}
	defer fsys.Close()
	return fn(fsys)
}

func (c *conn) reset() {}

// detached opens an independent connection for blocking reads (streams),
// so one blocked stream never stalls other work.
func (c *conn) detached() (*client.Fsys, error) {
	tconn, err := trust.DialTLS(c.name, c.addr, c.key)
	if err != nil {
		return nil, err
	}
	cc, err := client.NewConn(tconn)
	if err != nil {
		tconn.Close()
		return nil, err
	}
	fsys, err := cc.Attach(nil, c.user, "")
	if err != nil {
		cc.Close()
		return nil, err
	}
	return fsys, nil
}

// localLink serves the self node's tree over an in-memory pipe, so the
// local node is a uniform member of placement and pooling.
type localLink struct {
	mu   sync.Mutex
	dir  *nine.Dir
	user string
}

func (m *Mount) localLink() *localLink {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.local == nil {
		m.local = &localLink{dir: m.selfDir, user: m.id.Name}
	}
	return m.local
}

func (l *localLink) dialFS() (*client.Fsys, error) {
	a, b := net.Pipe()
	go nine.Serve(a, l.dir)
	c, err := client.NewConn(b)
	if err != nil {
		b.Close()
		return nil, err
	}
	fsys, err := c.Attach(nil, l.user, "")
	if err != nil {
		c.Close()
		return nil, err
	}
	return fsys, nil
}

func (l *localLink) withFS(fn func(*client.Fsys) error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	fsys, err := l.dialFS()
	if err != nil {
		return err
	}
	defer fsys.Close()
	return fn(fsys)
}

func (l *localLink) detached() (*client.Fsys, error) {
	return l.dialFS()
}

func (l *localLink) reset() {}

// link resolves a member name to a nodeLink; the local node is always
// online, remote nodes must be in the discovery set.
func (m *Mount) link(name string) (nodeLink, bool) {
	if name == m.id.Name {
		return m.localLink(), true
	}
	info, ok := m.nodeInfo(name)
	if !ok {
		return nil, false
	}
	return m.getConn(info), true
}

// loadOf reads a member's cpu_percent from its /load file.
func (m *Mount) loadOf(name string) (float64, bool) {
	l, ok := m.link(name)
	if !ok {
		return 0, false
	}
	var load struct {
		CPU float64 `json:"cpu_percent"`
	}
	err := l.withFS(func(fsys *client.Fsys) error {
		fid, err := fsys.Open("load", plan9.OREAD)
		if err != nil {
			return err
		}
		defer fid.Close()
		buf := make([]byte, 4096)
		n, err := fid.Read(buf)
		if err != nil {
			return err
		}
		return json.Unmarshal(buf[:n], &load)
	})
	if err != nil {
		return 0, false
	}
	return load.CPU, true
}

// relay is a directory whose children live on a remote node.
type relay struct {
	mu     sync.Mutex
	m      *Mount
	conn   nodeLink
	path   string // remote path from the node root, "" for root
	name   string
	qid    plan9.Qid
	pinned bool
	kids   map[string]nine.Node
	kidsAt time.Time
	key    ed25519.PublicKey
}

func newRelay(l nodeLink, info NodeInfo, m *Mount) *relay {
	r := &relay{
		m:    m,
		conn: l,
		name: info.Name,
		qid:  nine.NextQid(plan9.QTDIR),
		key:  info.Pubkey,
	}
	stored, ok := trust.Pinned(info.Name)
	switch {
	case ok && stored.Equal(info.Pubkey):
		r.pinned = true
	case ok:
		// conflicting pin: leave unpinned; access fails as pin broken
	case trust.Denied(info.Name):
		// explicitly revoked: stays untrusted until re-pinned
	case m.strict:
		// blocking TOFU: the pin file gates access
	default:
		// trust-on-first-use: auto-pin and move on
		if err := trust.Pin(info.Name, info.Pubkey); err == nil {
			r.pinned = true
		}
	}
	return r
}

const refreshInterval = 5 * time.Second

func (r *relay) sync() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.kids != nil && time.Since(r.kidsAt) < refreshInterval {
		return nil
	}
	return r.fetch()
}

// refresh force-fetches the remote listing, ignoring the cache.
func (r *relay) refresh() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fetch()
}

// fetch lists the remote dir and rebuilds children. Caller holds r.mu.
func (r *relay) fetch() error {
	path := r.path
	if path == "" {
		path = "/"
	}
	var entries []*plan9.Dir
	err := r.conn.withFS(func(fsys *client.Fsys) error {
		fid, err := fsys.Open(path, plan9.OREAD)
		if err != nil {
			return err
		}
		entries, err = fid.Dirreadall()
		fid.Close()
		return err
	})
	if err != nil {
		return err
	}
	kids := make(map[string]nine.Node, len(entries)+1)
	if r.path == "" {
		kids["pin"] = r.pinNode(r.pinned) // trust status and override
	}
	for _, e := range entries {
		childPath := e.Name
		if r.path != "" {
			childPath = r.path + "/" + e.Name
		}
		if e.Mode&plan9.DMDIR != 0 {
			kids[e.Name] = &relay{
				m:      r.m,
				conn:   r.conn,
				path:   childPath,
				name:   e.Name,
				qid:    nine.NextQid(plan9.QTDIR),
				pinned: true,
				key:    r.key,
			}
			continue
		}
		kids[e.Name] = remoteFile(r.m, r.conn, childPath, e)
	}
	r.kids = kids
	r.kidsAt = time.Now()
	return nil
}

// remoteFile builds a relayed file. Three cases:
//   - /run/new: a submit session implemented locally, so the
//     write-then-read-on-the-same-fid idiom survives the relay.
//   - streams (stdout/stderr/wait/exit): reads use a dedicated connection
//     so blocking never stalls the shared node connection.
//   - anything else: snapshot reads over the shared connection; writable
//     remote files get a write-through Writer.
func remoteFile(m *Mount, l nodeLink, path string, e *plan9.Dir) nine.Node {
	if e.Name == "new" && strings.HasSuffix(path, "run/new") {
		return newSubmitRelay(m, l, path)
	}
	mode := plan9.Perm(e.Mode & 0o777)
	if mode == 0 {
		mode = 0o444
	}
	length := int64(e.Length)
	streaming := isStreamFile(e.Name, path)
	f := nine.NewFile(e.Name, mode,
		func() int64 { return length },
		func(p []byte, off int64) (int, error) {
			if streaming {
				fsys, err := l.detached()
				if err != nil {
					return 0, err
				}
				defer fsys.Close()
				fid, err := fsys.Open(path, plan9.OREAD)
				if err != nil {
					return 0, err
				}
				defer fid.Close()
				if _, err := fid.Seek(off, 0); err != nil {
					return 0, err
				}
				n, err := fid.Read(p)
				if err == io.EOF {
					err = nil
				}
				return n, err
			}
			var n int
			var rerr error
			err := l.withFS(func(fsys *client.Fsys) error {
				fid, err := fsys.Open(path, plan9.OREAD)
				if err != nil {
					return err
				}
				defer fid.Close()
				if _, err := fid.Seek(off, 0); err != nil {
					return err
				}
				n, rerr = fid.Read(p)
				if rerr == io.EOF {
					rerr = nil
				}
				return rerr
			})
			if err != nil {
				return 0, err
			}
			return n, rerr
		})
	if mode&0o2 != 0 {
		f.Writer = func(p []byte, off int64) (int, error) {
			var n int
			var werr error
			err := l.withFS(func(fsys *client.Fsys) error {
				fid, err := fsys.Open(path, plan9.OWRITE)
				if err != nil {
					return err
				}
				defer fid.Close()
				if _, err := fid.Seek(off, 0); err != nil {
					return err
				}
				n, werr = fid.Write(p)
				return werr
			})
			if err != nil {
				return 0, err
			}
			return n, werr
		}
	}
	return f
}

func isStreamFile(name, path string) bool {
	if name != "stdout" && name != "stderr" && name != "wait" && name != "exit" {
		return false
	}
	return strings.HasPrefix(path, "run/") || strings.Contains(path, "/run/")
}

// submitRelay is the relayed /run/new: each open yields a local session that
// buffers the spec and submits it on first read.
type submitRelay struct {
	m    *Mount
	c    nodeLink
	path string
	qid  plan9.Qid
}

func newSubmitRelay(m *Mount, c nodeLink, path string) *submitRelay {
	return &submitRelay{m: m, c: c, path: path, qid: nine.NextQid(plan9.QTFILE)}
}

func (f *submitRelay) Qid() plan9.Qid { return f.qid }

func (f *submitRelay) Stat(name string) plan9.Dir {
	return plan9.Dir{Qid: f.qid, Mode: 0o666, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
}

func (f *submitRelay) Lookup(name string) (nine.Node, error) { return nil, nine.ErrNotFound }
func (f *submitRelay) Entries() ([]plan9.Dir, error)         { return nil, nil }
func (f *submitRelay) Read(p []byte, off int64) (int, error) { return 0, nine.ErrPerm }
func (f *submitRelay) Write(p []byte, off int64) (int, error) {
	return 0, nine.ErrPerm
}
func (f *submitRelay) Writable() bool { return true }
func (f *submitRelay) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (f *submitRelay) Remove(name string) error { return nine.ErrPerm }

func (f *submitRelay) Open(mode uint8) (nine.Node, error) {
	return &submitRelaySession{m: f.m, c: f.c, path: f.path, qid: nine.NextQid(plan9.QTFILE)}, nil
}

type submitRelaySession struct {
	m    *Mount
	c    nodeLink
	path string
	qid  plan9.Qid
	buf  []byte
	done bool
	out  []byte
}

func (s *submitRelaySession) Qid() plan9.Qid { return s.qid }

func (s *submitRelaySession) Stat(name string) plan9.Dir {
	d := plan9.Dir{Qid: s.qid, Mode: 0o666, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
	if s.done {
		d.Length = uint64(len(s.out))
	}
	return d
}

func (s *submitRelaySession) Lookup(name string) (nine.Node, error) { return nil, nine.ErrNotFound }
func (s *submitRelaySession) Entries() ([]plan9.Dir, error)         { return nil, nil }

func (s *submitRelaySession) Write(p []byte, off int64) (int, error) {
	if s.done {
		return 0, nine.ErrPerm
	}
	s.buf = append(s.buf, p...)
	return len(p), nil
}

func (s *submitRelaySession) Read(p []byte, off int64) (int, error) {
	if !s.done {
		err := s.c.withFS(func(fsys *client.Fsys) error {
			fid, err := fsys.Open(s.path, plan9.ORDWR)
			if err != nil {
				return err
			}
			defer fid.Close()
			if _, err := fid.Write([]byte(s.m.injectNS(string(s.buf)))); err != nil {
				return err
			}
			if _, err := fid.Seek(0, 0); err != nil {
				return err
			}
			id := make([]byte, 64)
			n, err := fid.Read(id)
			if err != nil && err != io.EOF {
				return err
			}
			s.out = id[:n]
			s.done = true
			return nil
		})
		if err != nil {
			return 0, err
		}
	}
	return copy(p, s.out), nil
}

func (s *submitRelaySession) Writable() bool                         { return true }
func (s *submitRelaySession) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (s *submitRelaySession) Remove(name string) error { return nine.ErrPerm }
func (s *submitRelaySession) Close() error             { return nil }

func (r *relay) Qid() plan9.Qid { return r.qid }

func (r *relay) Stat(name string) plan9.Dir {
	now := uint32(time.Now().Unix())
	return plan9.Dir{
		Qid: r.qid, Mode: plan9.DMDIR | 0o555, Atime: now, Mtime: now,
		Name: name, Uid: "c9", Gid: "c9", Muid: "c9",
	}
}

func (r *relay) Lookup(name string) (nine.Node, error) {
	r.mu.Lock()
	pinned := r.pinned
	r.mu.Unlock()
	if !pinned {
		if name == "pin" {
			return r.pinNode(pinned), nil
		}
		return nil, fmt.Errorf("%w: echo yes > /%s/pin", trust.ErrUnpinned, r.name)
	}
	if err := r.sync(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	n, ok := r.kids[name]
	r.mu.Unlock()
	if !ok {
		// the child may be newer than the cached listing (e.g. a fresh
		// job); force one refresh before giving up
		if err := r.refresh(); err != nil {
			return nil, err
		}
		r.mu.Lock()
		n, ok = r.kids[name]
		r.mu.Unlock()
	}
	if !ok {
		return nil, nine.ErrNotFound
	}
	return n, nil
}

func (r *relay) Entries() ([]plan9.Dir, error) {
	r.mu.Lock()
	pinned := r.pinned
	r.mu.Unlock()
	if !pinned {
		return []plan9.Dir{r.pinNode(pinned).Stat("pin")}, nil
	}
	if err := r.sync(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	names := make([]string, 0, len(r.kids))
	kids := make(map[string]nine.Node, len(r.kids))
	for k, v := range r.kids {
		names = append(names, k)
		kids[k] = v
	}
	r.mu.Unlock()
	sort.Strings(names)
	out := make([]plan9.Dir, 0, len(names))
	for _, name := range names {
		out = append(out, kids[name].Stat(name))
	}
	return out, nil
}

func (r *relay) Read(p []byte, off int64) (int, error)  { return 0, nine.ErrIsDir }
func (r *relay) Write(p []byte, off int64) (int, error) { return 0, nine.ErrIsDir }
func (r *relay) Writable() bool                         { return false }
func (r *relay) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (r *relay) Remove(name string) error { return nine.ErrPerm }

// pinNode is the trust file shown inside a node dir: read shows the
// fingerprint and trust state; writes confirm (yes) or revoke (no).
// pinned must reflect the state read under r.mu by the caller.
func (r *relay) pinNode(pinned bool) nine.Node {
	fp := base64.StdEncoding.EncodeToString(r.key)
	state := "untrusted"
	if pinned {
		state = "trusted"
	}
	content := fmt.Sprintf("pubkey %s\nname %s\ntrusted: %s\n", fp, r.name, state)
	f := nine.NewStaticFile("pin", 0o644, []byte(content))
	f.Writer = func(p []byte, off int64) (int, error) {
		switch strings.TrimSpace(string(p)) {
		case "yes":
			if err := trust.Pin(r.name, r.key); err != nil {
				return 0, err
			}
			r.conn.reset()
			r.mu.Lock()
			r.pinned = true
			r.kids = nil
			r.kidsAt = time.Time{}
			r.mu.Unlock()
		case "no":
			if err := trust.Deny(r.name); err != nil {
				return 0, err
			}
			r.conn.reset()
			r.mu.Lock()
			r.pinned = false
			r.kids = nil
			r.kidsAt = time.Time{}
			r.mu.Unlock()
		default:
			return 0, fmt.Errorf("write yes to trust, no to revoke")
		}
		return len(p), nil
	}
	return f
}
