//go:build linux

// Package fuse mounts a nine tree (the universal root) at a Linux
// mountpoint via bazil.org/fuse, so any shell can cd into computers.
package fuse

import (
	"context"
	"os"
	"sync"
	"syscall"
	"time"

	"bazil.org/fuse"
	"bazil.org/fuse/fs"
	"9fans.net/go/plan9"
	"github.com/Skills03/universal-computer/internal/nine"
)

// Mount serves root at mountpoint. Mount() blocks until the kernel has
// the filesystem; Serve runs in the background. The caller keeps the
// process alive.
func Mount(root nine.Node, mountpoint string) error {
	if err := os.MkdirAll(mountpoint, 0o755); err != nil {
		return err
	}
	c, err := fuse.Mount(mountpoint)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		done <- fs.Serve(c, &FS{root: root})
	}()
	return nil
}

// FS adapts a nine tree to the fuse kernel protocol.
type FS struct {
	root nine.Node
}

func (f *FS) Root() (fs.Node, error) {
	return &dirNode{node: f.root}, nil
}

type dirNode struct {
	mu   sync.Mutex
	node nine.Node
}

type fileNode struct {
	mu   sync.Mutex
	node nine.Node
}

type fileHandle struct {
	node nine.Node
}

func attr(d plan9.Dir, a *fuse.Attr) {
	a.Mode = os.FileMode(d.Mode&0o777) | os.ModePerm
	if d.Mode&plan9.DMDIR != 0 {
		a.Mode |= os.ModeDir
	}
	a.Size = d.Length
	a.Mtime = time.Unix(int64(d.Mtime), 0)
	a.Atime = time.Unix(int64(d.Atime), 0)
	a.Valid = 1 * time.Second
}

func (n *dirNode) Attr(ctx context.Context, a *fuse.Attr) error {
	attr(n.node.Stat(""), a)
	return nil
}

func (n *dirNode) Lookup(ctx context.Context, name string) (fs.Node, error) {
	child, err := n.node.Lookup(name)
	if err != nil {
		return nil, syscall.ENOENT
	}
	if child.Qid().Type&plan9.QTDIR != 0 {
		return &dirNode{node: child}, nil
	}
	return &fileNode{node: child}, nil
}

func (n *dirNode) ReadDirAll(ctx context.Context) ([]fuse.Dirent, error) {
	entries, err := n.node.Entries()
	if err != nil {
		return nil, err
	}
	out := make([]fuse.Dirent, 0, len(entries))
	for _, e := range entries {
		t := fuse.DT_File
		if e.Mode&plan9.DMDIR != 0 {
			t = fuse.DT_Dir
		}
		out = append(out, fuse.Dirent{Name: e.Name, Type: t})
	}
	return out, nil
}

func (n *dirNode) Mkdir(ctx context.Context, req *fuse.MkdirRequest) (fs.Node, error) {
	child, err := n.node.Create(req.Name, plan9.DMDIR|plan9.Perm(req.Mode.Perm()))
	if err != nil {
		return nil, err
	}
	return &dirNode{node: child}, nil
}

func (n *dirNode) Create(ctx context.Context, req *fuse.CreateRequest, resp *fuse.CreateResponse) (fs.Node, fs.Handle, error) {
	child, err := n.node.Create(req.Name, plan9.Perm(req.Mode.Perm()))
	if err != nil {
		return nil, nil, err
	}
	fn := &fileNode{node: child}
	h := &fileHandle{node: child}
	resp.Flags |= fuse.OpenDirectIO
	return fn, h, nil
}

func (n *dirNode) Remove(ctx context.Context, req *fuse.RemoveRequest) error {
	return n.node.Remove(req.Name)
}

func (n *fileNode) Attr(ctx context.Context, a *fuse.Attr) error {
	attr(n.node.Stat(""), a)
	return nil
}

func (n *fileNode) Open(ctx context.Context, req *fuse.OpenRequest, resp *fuse.OpenResponse) (fs.Handle, error) {
	if req.Dir {
		// opened as a directory via opendir on a file: reject
		return nil, syscall.ENOTDIR
	}
	if req.Flags.IsReadWrite() || req.Flags.IsWriteOnly() {
		if !n.node.Writable() {
			return nil, syscall.EACCES
		}
	}
	if req.Flags&fuse.OpenTruncate != 0 {
		if tn, ok := n.node.(interface{ Truncate() error }); ok {
			if err := tn.Truncate(); err != nil {
				return nil, err
			}
		}
	}
	resp.Flags |= fuse.OpenDirectIO
	return &fileHandle{node: n.node}, nil
}

func (h *fileHandle) Read(ctx context.Context, req *fuse.ReadRequest, resp *fuse.ReadResponse) error {
	buf := make([]byte, req.Size)
	n, err := h.node.Read(buf, req.Offset)
	if err != nil {
		return err
	}
	resp.Data = buf[:n]
	return nil
}

func (h *fileHandle) Write(ctx context.Context, req *fuse.WriteRequest, resp *fuse.WriteResponse) error {
	n, err := h.node.Write(req.Data, req.Offset)
	if err != nil {
		return err
	}
	resp.Size = n
	return nil
}

func (h *fileHandle) Flush(ctx context.Context, req *fuse.FlushRequest) error { return nil }
func (h *fileHandle) Release(ctx context.Context, req *fuse.ReleaseRequest) error {
	return nil
}
