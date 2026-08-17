package nine

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"9fans.net/go/plan9"
)

// ErrBadFid is returned for operations on unknown fids.
var ErrBadFid = errors.New("unknown fid")

type fid struct {
	mu     sync.Mutex
	node   Node
	parent Node
	name   string
	user   string
	opened bool
	mode   uint8
}

type srv struct {
	conn net.Conn
	root *Dir
	mu   sync.Mutex
	fids map[uint32]*fid
}

// Serve speaks 9P2000 on conn, serving root, until the connection closes.
func Serve(conn net.Conn, root *Dir) error {
	s := &srv{conn: conn, root: root, fids: make(map[uint32]*fid)}
	for {
		t, err := s.readMsg()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		r := s.dispatch(t)
		if r == nil {
			return fmt.Errorf("nine: nil reply to %v", t.Type)
		}
		if err := plan9.WriteFcall(conn, r); err != nil {
			return err
		}
	}
}

// readMsg reads one request, validating the size prefix first so garbage
// (a TLS ClientHello, a port scan) fails fast instead of blocking on a
// bogus message length.
func (s *srv) readMsg() (*plan9.Fcall, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
		return nil, err
	}
	size := uint32(hdr[0]) | uint32(hdr[1])<<8 | uint32(hdr[2])<<16 | uint32(hdr[3])<<24
	if size < 7 || size > 64*1024+plan9.IOHDRSIZE {
		return nil, fmt.Errorf("nine: implausible message size %d", size)
	}
	return plan9.ReadFcall(io.MultiReader(bytes.NewReader(hdr[:]), s.conn))
}

func errReply(t *plan9.Fcall, err error) *plan9.Fcall {
	return &plan9.Fcall{Type: plan9.Rerror, Tag: t.Tag, Ename: err.Error()}
}

func (s *srv) getFid(fidno uint32) *fid {
	s.mu.Lock()
	f := s.fids[fidno]
	s.mu.Unlock()
	return f
}

func (s *srv) setFid(fidno uint32, f *fid) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.fids[fidno]; dup {
		return fmt.Errorf("fid in use")
	}
	s.fids[fidno] = f
	return nil
}

func (s *srv) dispatch(t *plan9.Fcall) *plan9.Fcall {
	switch t.Type {
	case plan9.Tversion:
		return &plan9.Fcall{Type: plan9.Rversion, Tag: t.Tag, Msize: t.Msize, Version: plan9.VERSION9P}
	case plan9.Tauth:
		return errReply(t, errors.New("no authentication required"))
	case plan9.Tattach:
		return s.attach(t)
	case plan9.Tflush:
		return &plan9.Fcall{Type: plan9.Rflush, Tag: t.Tag}
	case plan9.Twalk:
		return s.walk(t)
	case plan9.Topen:
		return s.open(t)
	case plan9.Tcreate:
		return s.create(t)
	case plan9.Tread:
		return s.read(t)
	case plan9.Twrite:
		return s.write(t)
	case plan9.Tstat:
		return s.stat(t)
	case plan9.Tremove:
		return s.remove(t)
	case plan9.Tclunk:
		s.mu.Lock()
		f := s.fids[t.Fid]
		delete(s.fids, t.Fid)
		s.mu.Unlock()
		if f != nil {
			f.mu.Lock()
			n := f.node
			f.mu.Unlock()
			if c, ok := n.(interface{ Close() error }); ok {
				c.Close()
			}
		}
		return &plan9.Fcall{Type: plan9.Rclunk, Tag: t.Tag}
	default:
		return errReply(t, ErrPerm)
	}
}

func (s *srv) attach(t *plan9.Fcall) *plan9.Fcall {
	if err := s.setFid(t.Fid, &fid{node: s.root, name: "/", user: t.Uname}); err != nil {
		return errReply(t, err)
	}
	return &plan9.Fcall{Type: plan9.Rattach, Tag: t.Tag, Qid: s.root.Qid()}
}

func (s *srv) walk(t *plan9.Fcall) *plan9.Fcall {
	f := s.getFid(t.Fid)
	if f == nil {
		return errReply(t, ErrBadFid)
	}
	f.mu.Lock()
	cur := f.node
	name := f.name
	parent := f.parent
	user := f.user
	f.mu.Unlock()

	if len(t.Wname) == 0 {
		if t.Newfid == t.Fid {
			return &plan9.Fcall{Type: plan9.Rwalk, Tag: t.Tag}
		}
		if err := s.setFid(t.Newfid, &fid{node: cur, parent: parent, name: name, user: user}); err != nil {
			return errReply(t, err)
		}
		return &plan9.Fcall{Type: plan9.Rwalk, Tag: t.Tag}
	}

	wqid := make([]plan9.Qid, 0, len(t.Wname))
	for _, n := range t.Wname {
		next, err := cur.Lookup(n)
		if err != nil {
			if len(wqid) == 0 {
				return errReply(t, err)
			}
			return &plan9.Fcall{Type: plan9.Rwalk, Tag: t.Tag, Wqid: wqid}
		}
		parent, cur, name = cur, next, n
		wqid = append(wqid, cur.Qid())
	}
	if err := s.setFid(t.Newfid, &fid{node: cur, parent: parent, name: name, user: user}); err != nil {
		return errReply(t, err)
	}
	return &plan9.Fcall{Type: plan9.Rwalk, Tag: t.Tag, Wqid: wqid}
}

func (s *srv) open(t *plan9.Fcall) *plan9.Fcall {
	f := s.getFid(t.Fid)
	if f == nil {
		return errReply(t, ErrBadFid)
	}
	f.mu.Lock()
	user := f.user
	f.mu.Unlock()
	switch t.Mode & 0x3 {
	case 0, 3: // OREAD, OEXEC
	case 1, 2: // OWRITE, ORDWR
		if !f.node.Writable() {
			return errReply(t, ErrPerm)
		}
		if g, ok := f.node.(Gate); ok {
			if err := g.Allow(user); err != nil {
				return errReply(t, err)
			}
		}
	default:
		return errReply(t, errors.New("bad open mode"))
	}
	if t.Mode&plan9.OTRUNC != 0 {
		if ft, ok := f.node.(*File); ok && ft.Truncate != nil {
			ft.Truncate()
		} else if tn, ok := f.node.(interface{ Truncate() error }); ok {
			if err := tn.Truncate(); err != nil {
				return errReply(t, err)
			}
		}
	}
	f.mu.Lock()
	f.opened = true
	f.mode = t.Mode
	f.mu.Unlock()
	if s, ok := f.node.(OpenNode); ok {
		sess, err := s.Open(t.Mode)
		if err != nil {
			return errReply(t, err)
		}
		f.mu.Lock()
		f.node = sess
		f.mu.Unlock()
	}
	return &plan9.Fcall{Type: plan9.Ropen, Tag: t.Tag, Qid: f.node.Qid()}
}

func (s *srv) create(t *plan9.Fcall) *plan9.Fcall {
	f := s.getFid(t.Fid)
	if f == nil {
		return errReply(t, ErrBadFid)
	}
	f.mu.Lock()
	user := f.user
	f.mu.Unlock()
	if g, ok := f.node.(Gate); ok {
		if err := g.Allow(user); err != nil {
			return errReply(t, err)
		}
	}
	n, err := f.node.Create(t.Name, t.Perm)
	if err != nil {
		return errReply(t, err)
	}
	f.mu.Lock()
	f.parent = f.node
	f.node = n
	f.name = t.Name
	f.opened = true
	f.mode = t.Mode
	f.mu.Unlock()
	return &plan9.Fcall{Type: plan9.Rcreate, Tag: t.Tag, Qid: n.Qid()}
}

func (s *srv) read(t *plan9.Fcall) *plan9.Fcall {
	f := s.getFid(t.Fid)
	if f == nil {
		return errReply(t, ErrBadFid)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.opened {
		return errReply(t, errors.New("fid not open"))
	}
	off := int64(t.Offset)
	if f.node.Qid().Type&plan9.QTDIR != 0 {
		entries, err := f.node.Entries()
		if err != nil {
			return errReply(t, err)
		}
		buf := dirBytes(entries)
		if off >= int64(len(buf)) {
			return &plan9.Fcall{Type: plan9.Rread, Tag: t.Tag, Data: []byte{}}
		}
		buf = buf[off:]
		if int64(len(buf)) > int64(t.Count) {
			buf = buf[:t.Count]
		}
		return &plan9.Fcall{Type: plan9.Rread, Tag: t.Tag, Data: buf}
	}
	p := make([]byte, t.Count)
	n, err := f.node.Read(p, off)
	if err != nil {
		return errReply(t, err)
	}
	return &plan9.Fcall{Type: plan9.Rread, Tag: t.Tag, Data: p[:n]}
}

func (s *srv) write(t *plan9.Fcall) *plan9.Fcall {
	f := s.getFid(t.Fid)
	if f == nil {
		return errReply(t, ErrBadFid)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.opened || (f.mode&0x3 != 1 && f.mode&0x3 != 2) {
		return errReply(t, errors.New("fid not open for writing"))
	}
	if g, ok := f.node.(Gate); ok {
		if err := g.Allow(f.user); err != nil {
			return errReply(t, err)
		}
	}
	n, err := f.node.Write(t.Data, int64(t.Offset))
	if err != nil {
		return errReply(t, err)
	}
	return &plan9.Fcall{Type: plan9.Rwrite, Tag: t.Tag, Count: uint32(n)}
}

func (s *srv) stat(t *plan9.Fcall) *plan9.Fcall {
	f := s.getFid(t.Fid)
	if f == nil {
		return errReply(t, ErrBadFid)
	}
	f.mu.Lock()
	name := f.name
	d := f.node.Stat(name)
	f.mu.Unlock()
	b, err := d.Bytes()
	if err != nil {
		return errReply(t, err)
	}
	return &plan9.Fcall{Type: plan9.Rstat, Tag: t.Tag, Stat: b}
}

func (s *srv) remove(t *plan9.Fcall) *plan9.Fcall {
	f := s.getFid(t.Fid)
	if f == nil {
		return errReply(t, ErrBadFid)
	}
	f.mu.Lock()
	parent := f.parent
	name := f.name
	f.mu.Unlock()
	if parent == nil {
		return errReply(t, ErrPerm)
	}
	if err := parent.Remove(name); err != nil {
		return errReply(t, err)
	}
	s.mu.Lock()
	delete(s.fids, t.Fid)
	s.mu.Unlock()
	return &plan9.Fcall{Type: plan9.Rremove, Tag: t.Tag}
}

func dirBytes(entries []plan9.Dir) []byte {
	var buf []byte
	for i := range entries {
		b, err := entries[i].Bytes()
		if err != nil {
			continue
		}
		buf = append(buf, b...)
	}
	return buf
}
