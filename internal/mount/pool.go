package mount

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"9fans.net/go/plan9"
	"9fans.net/go/plan9/client"

	"github.com/Skills03/universal-computer/internal/nine"
	"github.com/Skills03/universal-computer/internal/pool"
	"github.com/Skills03/universal-computer/internal/registry"
)

// poolState is the mutable snapshot of one pool's definition, updated by
// both the registry mirror and local ctl writes.
type poolState struct {
	mu  sync.Mutex
	def pool.Def
}

func (st *poolState) snapshot() pool.Def {
	st.mu.Lock()
	d := st.def
	st.mu.Unlock()
	return d
}

func (st *poolState) update(d pool.Def) {
	st.mu.Lock()
	st.def = d
	st.mu.Unlock()
}

// poolDir is a pool directory: ctl, members, run, and one relay per online
// member. Joining a pool is walking into it. The run subtree is a single
// stable instance: its job table survives member-list refreshes.
type poolDir struct {
	m   *Mount
	st  *poolState
	qid plan9.Qid
	run *poolRunDir

	mu        sync.Mutex
	kids      map[string]nine.Node
	kidsAt    time.Time
	cachedSeq int
}

func newPoolDir(m *Mount, st *poolState) *poolDir {
	d := &poolDir{m: m, st: st, qid: nine.NextQid(plan9.QTDIR)}
	d.run = newPoolRunDir(m, st)
	return d
}

func (d *poolDir) Qid() plan9.Qid { return d.qid }

func (d *poolDir) Stat(name string) plan9.Dir {
	now := uint32(time.Now().Unix())
	return plan9.Dir{
		Qid: d.qid, Mode: plan9.DMDIR | 0o755, Atime: now, Mtime: now,
		Name: name, Uid: "c9", Gid: "c9", Muid: "c9",
	}
}

func (d *poolDir) refresh() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	def := d.st.snapshot()
	if d.kids != nil && def.Seq == d.cachedSeq && time.Since(d.kidsAt) < refreshInterval {
		return nil
	}
	kids := map[string]nine.Node{
		"ctl":     d.ctlNode(),
		"members": nine.NewStaticFile("members", 0o444, []byte(strings.Join(def.Members, "\n")+"\n")),
		"run":     d.run,
	}
	for _, member := range def.Members {
		if member == d.m.id.Name {
			n, err := d.m.root.Lookup(member)
			if err == nil {
				kids[member] = n
			}
			continue
		}
		info, ok := d.m.nodeInfo(member)
		if !ok {
			continue // member offline: listed in members, not bound in the tree
		}
		kids[member] = newRelay(d.m.getConn(info), info, d.m)
	}
	d.kids = kids
	d.kidsAt = time.Now()
	d.cachedSeq = def.Seq
	return nil
}

func (d *poolDir) Lookup(name string) (nine.Node, error) {
	if err := d.refresh(); err != nil {
		return nil, err
	}
	d.mu.Lock()
	n, ok := d.kids[name]
	d.mu.Unlock()
	if !ok {
		return nil, nine.ErrNotFound
	}
	return n, nil
}

func (d *poolDir) Entries() ([]plan9.Dir, error) {
	if err := d.refresh(); err != nil {
		return nil, err
	}
	d.mu.Lock()
	names := make([]string, 0, len(d.kids))
	kids := make(map[string]nine.Node, len(d.kids))
	for k, v := range d.kids {
		names = append(names, k)
		kids[k] = v
	}
	d.mu.Unlock()
	sort.Strings(names)
	out := make([]plan9.Dir, 0, len(names))
	for _, name := range names {
		out = append(out, kids[name].Stat(name))
	}
	return out, nil
}

func (d *poolDir) Read(p []byte, off int64) (int, error)  { return 0, nine.ErrIsDir }
func (d *poolDir) Write(p []byte, off int64) (int, error) { return 0, nine.ErrIsDir }
func (d *poolDir) Writable() bool                         { return false }
func (d *poolDir) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (d *poolDir) Remove(name string) error { return nine.ErrPerm }

// ctlNode is the admission control file. Writes carry membership commands:
//
//	<sanjeev@box>       join (policy open, or owner)
//	join <name>         join
//	leave <name>        leave (owner only)
func (d *poolDir) ctlNode() nine.Node {
	f := nine.NewFile("ctl", 0o622, func() int64 { return 0 },
		func(p []byte, off int64) (int, error) { return 0, nil })
	f.Writer = func(p []byte, off int64) (int, error) {
		return len(p), d.applyCtl(string(p))
	}
	return f
}

func (d *poolDir) applyCtl(text string) error {
	def := d.st.snapshot()
	amOwner := def.Owner == d.m.id.Name
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		var next *pool.Def
		switch fields[0] {
		case "join", "add":
			if len(fields) < 2 {
				return fmt.Errorf("usage: join <name>")
			}
			if !amOwner && def.Policy != pool.PolicyOpen {
				return fmt.Errorf("owner only: pool is %q", def.Policy)
			}
			next = def.AddMember(fields[1])
		case "leave", "remove":
			if len(fields) < 2 {
				return fmt.Errorf("usage: leave <name>")
			}
			if !amOwner {
				return fmt.Errorf("owner only")
			}
			next = def.RemoveMember(fields[1])
		default:
			if !amOwner && def.Policy != pool.PolicyOpen {
				return fmt.Errorf("owner only: pool is %q", def.Policy)
			}
			next = def.AddMember(fields[0])
		}
		if next == nil {
			continue
		}
		next.Sign(d.m.id.Key)
		if err := registry.WritePool(d.m.regAddr, next); err != nil {
			return err
		}
		d.st.update(*next)
		def = *next
	}
	d.mu.Lock()
	d.kids = nil
	d.mu.Unlock()
	return nil
}

// poolRunDir is /pool/run: a submit file with placement plus one dir per
// pool job, relaying the member's own job files.
type poolRunDir struct {
	m   *Mount
	st  *poolState
	qid plan9.Qid
	newF *poolSubmitFile

	mu   sync.Mutex
	jobs map[int]poolJob
	next int
}

type poolJob struct {
	member string
	mid    string // the member's own job id
}

func newPoolRunDir(m *Mount, st *poolState) *poolRunDir {
	r := &poolRunDir{
		m:    m,
		st:   st,
		qid:  nine.NextQid(plan9.QTDIR),
		jobs: make(map[int]poolJob),
		next: 1,
	}
	r.newF = &poolSubmitFile{run: r, qid: nine.NextQid(plan9.QTFILE)}
	return r
}

func (d *poolRunDir) Qid() plan9.Qid { return d.qid }

func (d *poolRunDir) Stat(name string) plan9.Dir {
	now := uint32(time.Now().Unix())
	return plan9.Dir{Qid: d.qid, Mode: plan9.DMDIR | 0o555, Atime: now, Mtime: now, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
}

func (d *poolRunDir) Lookup(name string) (nine.Node, error) {
	if name == "new" {
		return d.newF, nil
	}
	id, err := strconv.Atoi(name)
	if err != nil {
		return nil, nine.ErrNotFound
	}
	d.mu.Lock()
	job, ok := d.jobs[id]
	d.mu.Unlock()
	if !ok {
		return nil, nine.ErrNotFound
	}
	return newPoolJobDir(d.m, job), nil
}

func (d *poolRunDir) Entries() ([]plan9.Dir, error) {
	out := []plan9.Dir{d.newF.Stat("new")}
	d.mu.Lock()
	ids := make([]int, 0, len(d.jobs))
	for id := range d.jobs {
		ids = append(ids, id)
	}
	d.mu.Unlock()
	sort.Ints(ids)
	for _, id := range ids {
		out = append(out, newPoolJobDir(d.m, d.jobs[id]).Stat(strconv.Itoa(id)))
	}
	return out, nil
}

func (d *poolRunDir) Read(p []byte, off int64) (int, error)  { return 0, nine.ErrIsDir }
func (d *poolRunDir) Write(p []byte, off int64) (int, error) { return 0, nine.ErrIsDir }
func (d *poolRunDir) Writable() bool                         { return false }
func (d *poolRunDir) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (d *poolRunDir) Remove(name string) error { return nine.ErrPerm }

// place submits the spec to the least-loaded member and returns the pool
// job id and its location. The member's /load is read through its link;
// offline members are skipped.
func (d *poolRunDir) place(spec string) (int, poolJob, error) {
	spec = d.m.injectNS(spec)
	def := d.st.snapshot()
	best := ""
	bestLoad := 0.0
	found := false
	for _, member := range def.Members {
		load, ok := d.m.loadOf(member)
		if !ok {
			continue
		}
		if !found || load < bestLoad {
			best, bestLoad, found = member, load, true
		}
	}
	if !found {
		return 0, poolJob{}, fmt.Errorf("no online members")
	}
	l, _ := d.m.link(best)
	var mid string
	if err := l.withFS(func(fsys *client.Fsys) error {
		fid, err := fsys.Open("run/new", plan9.ORDWR)
		if err != nil {
			return err
		}
		defer fid.Close()
		if _, err := fid.Write([]byte(spec)); err != nil {
			return err
		}
		if _, err := fid.Seek(0, 0); err != nil {
			return err
		}
		buf := make([]byte, 64)
		n, err := fid.Read(buf)
		if err != nil {
			return err
		}
		mid = strings.TrimSpace(string(buf[:n]))
		return nil
	}); err != nil {
		return 0, poolJob{}, err
	}
	d.mu.Lock()
	id := d.next
	d.next++
	job := poolJob{member: best, mid: mid}
	d.jobs[id] = job
	d.mu.Unlock()
	return id, job, nil
}

// poolSubmitFile is /pool/run/new: write a spec, read the same fid for the
// pool job id.
type poolSubmitFile struct {
	run *poolRunDir
	qid plan9.Qid
}

func (f *poolSubmitFile) Qid() plan9.Qid { return f.qid }

func (f *poolSubmitFile) Stat(name string) plan9.Dir {
	return plan9.Dir{Qid: f.qid, Mode: 0o666, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
}

func (f *poolSubmitFile) Lookup(name string) (nine.Node, error) { return nil, nine.ErrNotFound }
func (f *poolSubmitFile) Entries() ([]plan9.Dir, error)         { return nil, nil }
func (f *poolSubmitFile) Read(p []byte, off int64) (int, error) { return 0, nine.ErrPerm }
func (f *poolSubmitFile) Write(p []byte, off int64) (int, error) {
	return 0, nine.ErrPerm
}
func (f *poolSubmitFile) Writable() bool { return true }
func (f *poolSubmitFile) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (f *poolSubmitFile) Remove(name string) error { return nine.ErrPerm }

func (f *poolSubmitFile) Open(mode uint8) (nine.Node, error) {
	return &poolSubmitSession{run: f.run, qid: nine.NextQid(plan9.QTFILE)}, nil
}

type poolSubmitSession struct {
	run  *poolRunDir
	qid  plan9.Qid
	buf  []byte
	done bool
	out  []byte
}

func (s *poolSubmitSession) Qid() plan9.Qid { return s.qid }

func (s *poolSubmitSession) Stat(name string) plan9.Dir {
	d := plan9.Dir{Qid: s.qid, Mode: 0o666, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
	if s.done {
		d.Length = uint64(len(s.out))
	}
	return d
}

func (s *poolSubmitSession) Lookup(name string) (nine.Node, error) { return nil, nine.ErrNotFound }
func (s *poolSubmitSession) Entries() ([]plan9.Dir, error)         { return nil, nil }

func (s *poolSubmitSession) Write(p []byte, off int64) (int, error) {
	if s.done {
		return 0, nine.ErrPerm
	}
	s.buf = append(s.buf, p...)
	return len(p), nil
}

func (s *poolSubmitSession) Read(p []byte, off int64) (int, error) {
	if !s.done {
		id, _, err := s.run.place(string(s.buf))
		if err != nil {
			return 0, err
		}
		s.out = []byte(fmt.Sprintf("%d\n", id))
		s.done = true
	}
	return copy(p, s.out), nil
}

func (s *poolSubmitSession) Writable() bool                         { return true }
func (s *poolSubmitSession) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (s *poolSubmitSession) Remove(name string) error { return nine.ErrPerm }
func (s *poolSubmitSession) Close() error             { return nil }

// poolJobDir relays a member's job files under a pool job id.
type poolJobDir struct {
	m   *Mount
	job poolJob
	qid plan9.Qid
}

func newPoolJobDir(m *Mount, job poolJob) *poolJobDir {
	return &poolJobDir{m: m, job: job, qid: nine.NextQid(plan9.QTDIR)}
}

var poolJobFiles = []string{"status", "spec", "where", "ns", "stdout", "stderr", "wait", "kill"}

func (d *poolJobDir) Qid() plan9.Qid { return d.qid }

func (d *poolJobDir) Stat(name string) plan9.Dir {
	now := uint32(time.Now().Unix())
	return plan9.Dir{Qid: d.qid, Mode: plan9.DMDIR | 0o555, Atime: now, Mtime: now, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
}

func (d *poolJobDir) Lookup(name string) (nine.Node, error) {
	if name == "where" {
		return nine.NewStaticFile("where", 0o444, []byte(d.job.member+"\n")), nil
	}
	switch name {
	case "status", "spec", "ns", "stdout", "stderr", "wait", "kill":
		l, ok := d.m.link(d.job.member)
		if !ok {
			return nil, fmt.Errorf("member %s offline", d.job.member)
		}
		mode := plan9.Perm(0o444)
		if name == "kill" {
			mode = 0o222
		}
		e := &plan9.Dir{Name: name, Mode: mode}
		return remoteFile(d.m, l, "run/"+d.job.mid+"/"+name, e), nil
	}
	return nil, nine.ErrNotFound
}

func (d *poolJobDir) Entries() ([]plan9.Dir, error) {
	out := make([]plan9.Dir, 0, len(poolJobFiles))
	for _, name := range poolJobFiles {
		out = append(out, plan9.Dir{
			Name: name, Mode: 0o444, Uid: "c9", Gid: "c9", Muid: "c9",
		})
	}
	return out, nil
}

func (d *poolJobDir) Read(p []byte, off int64) (int, error)  { return 0, nine.ErrIsDir }
func (d *poolJobDir) Write(p []byte, off int64) (int, error) { return 0, nine.ErrIsDir }
func (d *poolJobDir) Writable() bool                         { return false }
func (d *poolJobDir) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (d *poolJobDir) Remove(name string) error { return nine.ErrPerm }
