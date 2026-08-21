// Package fs exposes a local directory as a 9P tree: the host filesystem,
// bounded to one explicit root. Reads are served directly; writes and
// creates go through the node's capability gate; paths can never escape
// the root.
package fs

import (
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"9fans.net/go/plan9"

	"github.com/Skills03/universal-computer/internal/nine"
)

// New returns a 9P view of the directory root. gate authorizes
// resource-affecting operations (writes, creates, removes).
func New(root string, gate func(user string) error) nine.Node {
	root = filepath.Clean(root)
	return &fsDir{root: root, rel: ".", gate: gate, qid: qidFor(root, true)}
}

func qidFor(hostPath string, isDir bool) plan9.Qid {
	h := fnv.New64a()
	h.Write([]byte(hostPath))
	q := plan9.Qid{Path: h.Sum64()}
	if isDir {
		q.Type = plan9.QTDIR
	}
	return q
}

// resolve maps a relative element onto a host path, refusing traversal.
func resolve(root, rel, child string) string {
	if child == "" || child == "." || child == ".." ||
		strings.ContainsAny(child, `/\`) {
		return ""
	}
	p := filepath.Join(rel, child)
	if p == "." {
		return root
	}
	full := filepath.Join(root, p)
	if full != root && !strings.HasPrefix(full, root+string(filepath.Separator)) {
		return ""
	}
	return full
}

type fsDir struct {
	root string
	rel  string
	gate func(user string) error
	qid  plan9.Qid
}

type fsFile struct {
	root string
	rel  string
	gate func(user string) error
	qid  plan9.Qid
}

func statFor(root, rel string) (os.FileInfo, error) {
	full := filepath.Join(root, rel)
	return os.Stat(full)
}

func permOf(fi os.FileInfo) plan9.Perm {
	mode := plan9.Perm(0o444)
	if fi.IsDir() {
		mode = plan9.DMDIR | 0o755
	} else if fi.Mode().Perm()&0o222 != 0 {
		mode = 0o644
	}
	return mode
}

func (d *fsDir) dirEntry(full string, fi os.FileInfo, name string) plan9.Dir {
	q := qidFor(full, fi.IsDir())
	return plan9.Dir{
		Qid: q, Mode: permOf(fi), Length: uint64(fi.Size()),
		Atime: uint32(fi.ModTime().Unix()), Mtime: uint32(fi.ModTime().Unix()),
		Name: name, Uid: "c9", Gid: "c9", Muid: "c9",
	}
}

func (d *fsDir) Qid() plan9.Qid { return d.qid }

func (d *fsDir) Stat(name string) plan9.Dir {
	fi, err := statFor(d.root, d.rel)
	if err != nil {
		fi = &nullInfo{}
	}
	return d.dirEntry(filepath.Join(d.root, d.rel), fi, name)
}

type nullInfo struct{}

func (nullInfo) Name() string       { return "" }
func (nullInfo) Size() int64        { return 0 }
func (nullInfo) Mode() os.FileMode  { return 0 }
func (nullInfo) ModTime() time.Time { return time.Time{} }
func (nullInfo) IsDir() bool        { return false }
func (nullInfo) Sys() any           { return nil }

func (d *fsDir) Lookup(name string) (nine.Node, error) {
	full := resolve(d.root, d.rel, name)
	if full == "" {
		return nil, nine.ErrNotFound
	}
	fi, err := os.Stat(full)
	if err != nil {
		return nil, nine.ErrNotFound
	}
	if fi.IsDir() {
		return &fsDir{root: d.root, rel: filepath.Join(d.rel, name), gate: d.gate, qid: qidFor(full, true)}, nil
	}
	return &fsFile{root: d.root, rel: filepath.Join(d.rel, name), gate: d.gate, qid: qidFor(full, false)}, nil
}

func (d *fsDir) Entries() ([]plan9.Dir, error) {
	entries, err := os.ReadDir(filepath.Join(d.root, d.rel))
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	out := make([]plan9.Dir, 0, len(entries))
	for _, e := range entries {
		full := filepath.Join(d.root, d.rel, e.Name())
		fi, err := os.Stat(full)
		if err != nil {
			continue
		}
		out = append(out, d.dirEntry(full, fi, e.Name()))
	}
	return out, nil
}

func (d *fsDir) Read(p []byte, off int64) (int, error)  { return 0, nine.ErrIsDir }
func (d *fsDir) Write(p []byte, off int64) (int, error) { return 0, nine.ErrIsDir }
func (d *fsDir) Writable() bool                         { return false }
func (d *fsDir) Allow(user string) error {
	if d.gate == nil {
		return nil
	}
	return d.gate(user)
}

func (d *fsDir) Create(name string, perm plan9.Perm) (nine.Node, error) {
	full := resolve(d.root, d.rel, name)
	if full == "" {
		return nil, nine.ErrNotFound
	}
	if perm&plan9.DMDIR != 0 {
		if err := os.MkdirAll(full, 0o755); err != nil {
			return nil, err
		}
		return &fsDir{root: d.root, rel: filepath.Join(d.rel, name), gate: d.gate, qid: qidFor(full, true)}, nil
	}
	f, err := os.OpenFile(full, os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	f.Close()
	return &fsFile{root: d.root, rel: filepath.Join(d.rel, name), gate: d.gate, qid: qidFor(full, false)}, nil
}

func (d *fsDir) Remove(name string) error {
	full := resolve(d.root, d.rel, name)
	if full == "" {
		return nine.ErrNotFound
	}
	return os.Remove(full)
}

func (f *fsFile) Qid() plan9.Qid { return f.qid }

func (f *fsFile) Stat(name string) plan9.Dir {
	fi, err := statFor(f.root, f.rel)
	if err != nil {
		fi = &nullInfo{}
	}
	return plan9.Dir{
		Qid: f.qid, Mode: permOf(fi), Length: uint64(fi.Size()),
		Atime: uint32(fi.ModTime().Unix()), Mtime: uint32(fi.ModTime().Unix()),
		Name: name, Uid: "c9", Gid: "c9", Muid: "c9",
	}
}

func (f *fsFile) Lookup(name string) (nine.Node, error) { return nil, nine.ErrNotFound }
func (f *fsFile) Entries() ([]plan9.Dir, error)         { return nil, nil }
func (f *fsFile) Writable() bool                        { return true }
func (f *fsFile) Allow(user string) error {
	if f.gate == nil {
		return nil
	}
	return f.gate(user)
}

func (f *fsFile) Read(p []byte, off int64) (int, error) {
	fh, err := os.Open(filepath.Join(f.root, f.rel))
	if err != nil {
		return 0, err
	}
	defer fh.Close()
	n, err := fh.ReadAt(p, off)
	if err == io.EOF && n > 0 {
		err = nil
	}
	return n, err
}

func (f *fsFile) Write(p []byte, off int64) (int, error) {
	fh, err := os.OpenFile(filepath.Join(f.root, f.rel), os.O_WRONLY, 0)
	if err != nil {
		return 0, err
	}
	defer fh.Close()
	return fh.WriteAt(p, off)
}

// Truncate implements the OTRUNC open flag.
func (f *fsFile) Truncate() error {
	return os.Truncate(filepath.Join(f.root, f.rel), 0)
}

func (f *fsFile) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (f *fsFile) Remove(name string) error { return nine.ErrPerm }
