package nine

import (
	"errors"
	"net"
	"testing"
	"time"

	"9fans.net/go/plan9"
	"9fans.net/go/plan9/client"
)

func serveTestTree(t *testing.T, root *Dir) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		Serve(conn, root)
	}()
	return ln.Addr().String()
}

func testTree() *Dir {
	root := NewDir(0o555)
	root.Add("addr", NewStaticFile("addr", 0o444, []byte("tcp!127.0.0.1!564\n")))
	root.Add("who", NewStaticFile("who", 0o444, []byte("name=sanjeev@box\n")))
	root.Add("specs", NewStaticFile("specs", 0o444, []byte("{\"cores\":8}\n")))
	sub := NewDir(0o555)
	sub.Add("hello", NewStaticFile("hello", 0o444, []byte("world\n")))
	root.AddDir("run", sub)
	return root
}

func TestAttachWalkRead(t *testing.T) {
	addr := serveTestTree(t, testTree())
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	defer fsys.Close()

	fid, err := fsys.Open("addr", plan9.OREAD)
	if err != nil {
		t.Fatalf("open addr: %v", err)
	}
	buf := make([]byte, 64)
	n, err := fid.Read(buf)
	if err != nil {
		t.Fatalf("read addr: %v", err)
	}
	if string(buf[:n]) != "tcp!127.0.0.1!564\n" {
		t.Fatalf("addr = %q", buf[:n])
	}
	fid.Close()

	d, err := fsys.Stat("addr")
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if d.Name != "addr" || d.Length != 18 {
		t.Fatalf("stat = %+v", d)
	}

	root, err := fsys.Open("/", plan9.OREAD)
	if err != nil {
		t.Fatalf("open /: %v", err)
	}
	runFid, err := root.Walk("run")
	if err != nil {
		t.Fatalf("walk run: %v", err)
	}
	if err := runFid.Open(plan9.OREAD); err != nil {
		t.Fatalf("open run: %v", err)
	}
	entries, err := runFid.Dirreadall()
	if err != nil {
		t.Fatalf("dirread: %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "hello" {
		t.Fatalf("entries = %+v", entries)
	}
	runFid.Close()
	root.Close()
}

func TestRootDirListing(t *testing.T) {
	addr := serveTestTree(t, testTree())
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	defer fsys.Close()

	root, err := fsys.Open("/", plan9.OREAD)
	if err != nil {
		t.Fatalf("open /: %v", err)
	}
	entries, err := root.Dirreadall()
	if err != nil {
		t.Fatalf("dirread: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("root entries = %+v", entries)
	}
	root.Close()
}

func TestLoadFileRefreshes(t *testing.T) {
	var n int
	root := NewDir(0o555)
	root.Add("load", NewFile("load", 0o444,
		func() int64 { return int64(10 + n) },
		func(p []byte, off int64) (int, error) {
			b := make([]byte, 10+n)
			return copy(p, b[off:]), nil
		}))
	addr := serveTestTree(t, root)
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	defer fsys.Close()

	fid, err := fsys.Open("load", plan9.OREAD)
	if err != nil {
		t.Fatal(err)
	}
	defer fid.Close()
	if _, err := fid.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	got, err := fid.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got != 10 {
		t.Fatalf("first read = %d bytes", got)
	}
	n = 5
	time.Sleep(10 * time.Millisecond)
	if _, err := fid.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	got, err = fid.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got != 15 {
		t.Fatalf("second read = %d bytes", got)
	}
}

func TestCreateWriteReadRemove(t *testing.T) {
	root := testTree()
	dir := NewDir(0o755)
	dir.SetCreate(func(name string, perm plan9.Perm) (Node, error) {
		return NewMutableFile(name, perm), nil
	})
	root.AddDir("make", dir)

	addr := serveTestTree(t, root)
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	defer fsys.Close()

	// create
	fid, err := fsys.Open("make", plan9.OREAD)
	if err != nil {
		t.Fatal(err)
	}
	if err := fid.Create("newfile", plan9.OWRITE, 0o666); err != nil {
		t.Fatalf("create: %v", err)
	}
	// per 9P the fid now refers to the new file: write and read it back
	if _, err := fid.Write([]byte("content")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := fid.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := fid.Read(buf)
	fid.Close()
	if err != nil || string(buf[:n]) != "content" {
		t.Fatalf("read back = %q, %v", buf[:n], err)
	}

	// remove
	parent, err := fsys.Open("make", plan9.OREAD)
	if err != nil {
		t.Fatal(err)
	}
	gone, err := parent.Walk("newfile")
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if err := gone.Remove(); err != nil {
		t.Fatalf("remove: %v", err)
	}
	parent.Close()
	if _, err := fsys.Stat("make/newfile"); err == nil {
		t.Fatal("file still exists after remove")
	}
}

func TestWriteGate(t *testing.T) {
	root := testTree()
	deny := true
	f := NewMutableFile("gated", 0o622)
	f.Gate = func(user string) error {
		if deny {
			return errors.New("nope")
		}
		if user != "allowed" {
			return errors.New("unknown user " + user)
		}
		return nil
	}
	root.Add("gated", f)

	addr := serveTestTree(t, root)
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	defer fsys.Close()

	// the gate fires at open time for write mode: fail fast
	fid, err := fsys.Open("gated", plan9.OWRITE)
	if err == nil {
		fid.Close()
		t.Fatal("open passed the gate")
	}
	deny = false
	fid, err = fsys.Open("gated", plan9.OWRITE)
	if err == nil {
		fid.Close()
		t.Fatal("open passed with an unauthenticated attach name")
	}
	// read mode is never gated
	fid, err = fsys.Open("gated", plan9.OREAD)
	if err != nil {
		t.Fatalf("read open: %v", err)
	}
	fid.Close()
}

func TestOpenGate(t *testing.T) {
	root := testTree()
	sub := NewDir(0o755)
	sub.SetCreate(func(name string, perm plan9.Perm) (Node, error) {
		return NewMutableFile(name, perm), nil
	})
	sub.Gate = func(user string) error { return errors.New("no create for you") }
	root.AddDir("gateddir", sub)

	addr := serveTestTree(t, root)
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	defer fsys.Close()

	fid, err := fsys.Open("gateddir", plan9.OREAD)
	if err != nil {
		t.Fatal(err)
	}
	defer fid.Close()
	if err := fid.Create("x", plan9.OWRITE, 0o666); err == nil {
		t.Fatal("create passed the dir gate")
	}
}

func TestSessionCloseOnClunk(t *testing.T) {
	closed := make(chan struct{}, 1)
	root := NewDir(0o555)
	sub := NewDir(0o555)
	file := &sessionFile{onClose: func() error {
		select {
		case closed <- struct{}{}:
		default:
		}
		return nil
	}}
	sub.Add("sess", file)
	root.AddDir("d", sub)

	addr := serveTestTree(t, root)
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	defer fsys.Close()

	fid, err := fsys.Open("d/sess", plan9.ORDWR)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
		t.Fatal("session closed before clunk")
	default:
	}
	fid.Close()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("session Close not called on clunk")
	}
}

func TestPartialWalkFails(t *testing.T) {
	addr := serveTestTree(t, testTree())
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	defer fsys.Close()
	if _, err := fsys.Open("run/nonexistent", plan9.OREAD); err == nil {
		t.Fatal("walk to missing element succeeded")
	}
}

func TestBadFid(t *testing.T) {
	addr := serveTestTree(t, testTree())
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	defer fsys.Close()
	fid, err := fsys.Open("addr", plan9.OREAD)
	if err != nil {
		t.Fatal(err)
	}
	fid.Close()
	buf := make([]byte, 8)
	if _, err := fid.Read(buf); err == nil {
		t.Fatal("read on clunked fid succeeded")
	}
}

func TestOtrunc(t *testing.T) {
	root := testTree()
	root.Add("buf", NewMutableFile("buf", 0o622))

	addr := serveTestTree(t, root)
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	defer fsys.Close()

	fid, err := fsys.Open("buf", plan9.OWRITE)
	if err != nil {
		t.Fatal(err)
	}
	fid.Write([]byte("hello"))
	fid.Close()

	fid, err = fsys.Open("buf", plan9.OWRITE|plan9.OTRUNC)
	if err != nil {
		t.Fatal(err)
	}
	fid.Write([]byte("x"))
	fid.Close()

	read, err := fsys.Open("buf", plan9.OREAD)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	buf := make([]byte, 32)
	n, err := read.Read(buf)
	if err != nil || string(buf[:n]) != "x" {
		t.Fatalf("after OTRUNC = %q, %v", buf[:n], err)
	}
}

// sessionFile is a file whose open yields a session node with a Close hook.
type sessionFile struct {
	qid     plan9.Qid
	onClose func() error
}

func (f *sessionFile) Qid() plan9.Qid { return f.qid }

func (f *sessionFile) Stat(name string) plan9.Dir {
	return plan9.Dir{Qid: f.qid, Mode: 0o666, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
}
func (f *sessionFile) Lookup(name string) (Node, error) { return nil, ErrNotFound }
func (f *sessionFile) Entries() ([]plan9.Dir, error)    { return nil, nil }
func (f *sessionFile) Read(p []byte, off int64) (int, error) {
	return 0, ErrPerm
}
func (f *sessionFile) Write(p []byte, off int64) (int, error) { return 0, ErrPerm }
func (f *sessionFile) Writable() bool                         { return true }
func (f *sessionFile) Create(name string, perm plan9.Perm) (Node, error) {
	return nil, ErrPerm
}
func (f *sessionFile) Remove(name string) error { return ErrPerm }

func (f *sessionFile) Open(mode uint8) (Node, error) {
	return &sessionNode{parent: f, qid: NextQid(plan9.QTFILE)}, nil
}

type sessionNode struct {
	parent *sessionFile
	qid    plan9.Qid
}

func (s *sessionNode) Qid() plan9.Qid { return s.qid }

func (s *sessionNode) Stat(name string) plan9.Dir {
	return plan9.Dir{Qid: s.qid, Mode: 0o666, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
}
func (s *sessionNode) Lookup(name string) (Node, error) { return nil, ErrNotFound }
func (s *sessionNode) Entries() ([]plan9.Dir, error)    { return nil, nil }
func (s *sessionNode) Read(p []byte, off int64) (int, error) {
	return 0, nil
}
func (s *sessionNode) Write(p []byte, off int64) (int, error) { return len(p), nil }
func (s *sessionNode) Writable() bool                         { return true }
func (s *sessionNode) Create(name string, perm plan9.Perm) (Node, error) {
	return nil, ErrPerm
}
func (s *sessionNode) Remove(name string) error { return ErrPerm }
func (s *sessionNode) Close() error             { return s.parent.onClose() }

func TestGarbageConnectionFailsFast(t *testing.T) {
	addr := serveTestTree(t, testTree())
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// a TLS ClientHello is garbage to a 9P server
	conn.Write([]byte{0x16, 0x03, 0x01, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00})
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("server kept a garbage connection open")
	}
}
