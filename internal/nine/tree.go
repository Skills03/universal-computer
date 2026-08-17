// Package nine is a thin scaffold for synthetic 9P file servers: a tree of
// dirs and closure-backed files, plus a server loop that speaks 9P2000.
package nine

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"9fans.net/go/plan9"
)

var (
	// ErrIsDir is returned when reading a directory as a file.
	ErrIsDir = errors.New("is a directory")
	// ErrPerm is a generic permission error.
	ErrPerm = errors.New("permission denied")
	// ErrNotFound is returned when a walk element does not exist.
	ErrNotFound = errors.New("file does not exist")
)

var qidCounter atomic.Uint64

// NextQid returns a fresh qid of the given type.
func NextQid(t uint8) plan9.Qid {
	return plan9.Qid{Type: t, Path: qidCounter.Add(1)}
}

const (
	user  = "c9"
	group = "c9"
)

// Node is anything that can live in a tree.
type Node interface {
	Qid() plan9.Qid
	Stat(name string) plan9.Dir
	Lookup(name string) (Node, error)
	Entries() ([]plan9.Dir, error)
	Read(p []byte, off int64) (int, error)
	Write(p []byte, off int64) (int, error)
	Writable() bool
	Create(name string, perm plan9.Perm) (Node, error)
	Remove(name string) error
}

// OpenNode is implemented by files that produce a per-fid session when
// opened (like /net/tcp or pipes): the returned node replaces the file for
// that fid's reads and writes, and is closed (via Close hook) on clunk.
type OpenNode interface {
	Open(mode uint8) (Node, error)
}

// Gate is implemented by nodes that authorize resource-affecting
// operations (writes, session opens) against the attaching user.
type Gate interface {
	Allow(user string) error
}

// Dir is a directory in the synthetic tree.
type Dir struct {
	mu     sync.RWMutex
	kids   map[string]Node
	qid    plan9.Qid
	Mode   plan9.Perm
	create func(name string, perm plan9.Perm) (Node, error)
	Gate   func(user string) error // optional authorization for creates
}

// NewDir creates a directory with the given permissions (default 0555).
func NewDir(mode plan9.Perm) *Dir {
	if mode == 0 {
		mode = 0o555
	}
	return &Dir{
		kids: make(map[string]Node),
		qid:  NextQid(plan9.QTDIR),
		Mode: plan9.DMDIR | mode,
	}
}

// Add places a node under a name. It fails if the name is taken.
func (d *Dir) Add(name string, n Node) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.kids[name]; ok {
		return fmt.Errorf("%q already exists", name)
	}
	d.kids[name] = n
	return nil
}

// AddDir places a directory under a name.
func (d *Dir) AddDir(name string, sub *Dir) error {
	return d.Add(name, sub)
}

// SetCreate installs the hook called by Tcreate on this directory.
func (d *Dir) SetCreate(fn func(name string, perm plan9.Perm) (Node, error)) {
	d.create = fn
}

// List returns a snapshot of the directory's children.
func (d *Dir) List() map[string]Node {
	d.mu.RLock()
	out := make(map[string]Node, len(d.kids))
	for k, v := range d.kids {
		out[k] = v
	}
	d.mu.RUnlock()
	return out
}

// Qid returns the directory's qid.
func (d *Dir) Qid() plan9.Qid { return d.qid }

func (d *Dir) Lookup(name string) (Node, error) {
	d.mu.RLock()
	n, ok := d.kids[name]
	d.mu.RUnlock()
	if !ok {
		return nil, ErrNotFound
	}
	return n, nil
}

func (d *Dir) Entries() ([]plan9.Dir, error) {
	kids := d.List()
	names := make([]string, 0, len(kids))
	for name := range kids {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]plan9.Dir, 0, len(names))
	for _, name := range names {
		out = append(out, kids[name].Stat(name))
	}
	return out, nil
}

// Stat returns the directory's stat data as it appears under name.
func (d *Dir) Stat(name string) plan9.Dir {
	now := uint32(time.Now().Unix())
	return plan9.Dir{
		Qid: d.qid, Mode: d.Mode, Atime: now, Mtime: now,
		Name: name, Uid: user, Gid: group, Muid: user,
	}
}

// Allow authorizes a create on this directory.
func (d *Dir) Allow(u string) error {
	if d.Gate == nil {
		return nil
	}
	return d.Gate(u)
}

func (d *Dir) Read(p []byte, off int64) (int, error)  { return 0, ErrIsDir }
func (d *Dir) Write(p []byte, off int64) (int, error) { return 0, ErrIsDir }
func (d *Dir) Writable() bool                         { return false }

func (d *Dir) Create(name string, perm plan9.Perm) (Node, error) {
	if d.create == nil {
		return nil, ErrPerm
	}
	n, err := d.create(name, perm)
	if err != nil {
		return nil, err
	}
	if err := d.Add(name, n); err != nil {
		return nil, err
	}
	return n, nil
}

func (d *Dir) Remove(name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.kids[name]; !ok {
		return ErrNotFound
	}
	delete(d.kids, name)
	return nil
}

// File is a file backed by closures.
type File struct {
	mu       sync.Mutex
	name     string
	qid      plan9.Qid
	Mode     plan9.Perm
	Size     func() int64
	Reader   func(p []byte, off int64) (int, error)
	Writer   func(p []byte, off int64) (int, error) // nil: read-only
	Statter  func(d plan9.Dir) plan9.Dir            // optional stat override
	Truncate func()                                 // called on OTRUNC open
	Gate     func(user string) error                // optional authorization
	buf      []byte                                 // mutable content, when used
}

// Allow authorizes a resource-affecting operation.
func (f *File) Allow(user string) error {
	if f.Gate == nil {
		return nil
	}
	return f.Gate(user)
}

// NewFile creates a file. size may be nil; read is required.
func NewFile(name string, mode plan9.Perm, size func() int64, read func(p []byte, off int64) (int, error)) *File {
	if mode == 0 {
		mode = 0o444
	}
	return &File{
		name:   name,
		qid:    NextQid(plan9.QTFILE),
		Mode:   mode,
		Size:   size,
		Reader: read,
	}
}

// NewStaticFile creates a file with fixed content.
func NewStaticFile(name string, mode plan9.Perm, content []byte) *File {
	size := int64(len(content))
	return NewFile(name, mode, func() int64 { return size }, func(p []byte, off int64) (int, error) {
		if off >= size {
			return 0, nil
		}
		return copy(p, content[off:]), nil
	})
}

// NewMutableFile creates a writable file backed by an in-memory buffer.
func NewMutableFile(name string, mode plan9.Perm) *File {
	if mode == 0 {
		mode = 0o666
	}
	f := NewFile(name, mode, nil, nil)
	f.Size = func() int64 {
		f.mu.Lock()
		n := int64(len(f.buf))
		f.mu.Unlock()
		return n
	}
	f.Reader = func(p []byte, off int64) (int, error) {
		f.mu.Lock()
		buf := f.buf
		f.mu.Unlock()
		if off >= int64(len(buf)) {
			return 0, nil
		}
		return copy(p, buf[off:]), nil
	}
	f.Writer = func(p []byte, off int64) (int, error) {
		f.mu.Lock()
		if int64(len(f.buf)) < off+int64(len(p)) {
			f.buf = append(f.buf, make([]byte, off+int64(len(p))-int64(len(f.buf)))...)
		}
		copy(f.buf[off:], p)
		f.mu.Unlock()
		return len(p), nil
	}
	f.Truncate = func() {
		f.mu.Lock()
		f.buf = nil
		f.mu.Unlock()
	}
	return f
}

// Bytes returns a copy of the file's current content. For closure-backed
// files it reads the whole content through the Reader.
func (f *File) Bytes() []byte {
	f.mu.Lock()
	buf := append([]byte(nil), f.buf...)
	f.mu.Unlock()
	if f.Reader == nil {
		return buf
	}
	size := int64(0)
	if f.Size != nil {
		size = f.Size()
	}
	if size <= 0 && len(buf) == 0 {
		p := make([]byte, 64*1024)
		n, err := f.Reader(p, 0)
		if err != nil {
			return nil
		}
		return p[:n]
	}
	p := make([]byte, size)
	n, err := f.Reader(p, 0)
	if err != nil {
		return nil
	}
	return p[:n]
}

// Qid returns the file's qid.
func (f *File) Qid() plan9.Qid { return f.qid }

func (f *File) Lookup(name string) (Node, error) { return nil, ErrNotFound }
func (f *File) Entries() ([]plan9.Dir, error)    { return nil, nil }
func (f *File) Writable() bool                   { return f.Writer != nil }
func (f *File) Create(name string, perm plan9.Perm) (Node, error) {
	return nil, ErrPerm
}
func (f *File) Remove(name string) error { return ErrPerm }

func (f *File) Stat(name string) plan9.Dir {
	d := plan9.Dir{
		Qid: f.qid, Mode: f.Mode, Atime: uint32(time.Now().Unix()),
		Mtime: uint32(time.Now().Unix()), Name: name,
		Uid: user, Gid: group, Muid: user,
	}
	if f.Size != nil {
		d.Length = uint64(f.Size())
	}
	if f.Statter != nil {
		d = f.Statter(d)
	}
	return d
}

func (f *File) Read(p []byte, off int64) (int, error) {
	return f.Reader(p, off)
}

func (f *File) Write(p []byte, off int64) (int, error) {
	if f.Writer == nil {
		return 0, ErrPerm
	}
	return f.Writer(p, off)
}
