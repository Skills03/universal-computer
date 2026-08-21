package fs

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"9fans.net/go/plan9"
	"9fans.net/go/plan9/client"

	"github.com/Skills03/universal-computer/internal/nine"
)

func serve(t *testing.T, root nine.Node) string {
	t.Helper()
	dir := nine.NewDir(0o555)
	dir.Add("root", root)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				nine.Serve(conn, dir)
			}()
		}
	}()
	return ln.Addr().String()
}

func readFile(t *testing.T, fsys *client.Fsys, path string) string {
	t.Helper()
	fid, err := fsys.Open(path, plan9.OREAD)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer fid.Close()
	buf := make([]byte, 4096)
	n, err := fid.Read(buf)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(buf[:n])
}

func TestTreeOps(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hi\n"), 0o644)
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)

	addr := serve(t, New(dir, nil))
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	if got := readFile(t, fsys, "root/hello.txt"); got != "hi\n" {
		t.Fatalf("read = %q", got)
	}
	// write with truncate (echo > file)
	fid, err := fsys.Open("root/hello.txt", plan9.OWRITE|plan9.OTRUNC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fid.Write([]byte("new\n")); err != nil {
		t.Fatal(err)
	}
	fid.Close()
	if got := readFile(t, fsys, "root/hello.txt"); got != "new\n" {
		t.Fatalf("after write = %q", got)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "hello.txt")); string(b) != "new\n" {
		t.Fatalf("host file = %q", b)
	}
	// mkdir + create + rm
	parent, err := fsys.Open("root", plan9.OREAD)
	if err != nil {
		t.Fatal(err)
	}
	if err := parent.Create("made", plan9.OREAD, plan9.DMDIR|0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	parent.Close()
	if _, err := os.Stat(filepath.Join(dir, "made")); err != nil {
		t.Fatalf("host dir missing: %v", err)
	}
	parent, _ = fsys.Open("root", plan9.OREAD)
	fid2, err := parent.Walk("made")
	if err != nil {
		t.Fatal(err)
	}
	if err := fid2.Remove(); err != nil {
		t.Fatalf("rmdir: %v", err)
	}
	parent.Close()
	if _, err := os.Stat(filepath.Join(dir, "made")); err == nil {
		t.Fatal("host dir still exists")
	}
	// listing shows dirs and files
	root, err := fsys.Open("root", plan9.OREAD)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := root.Dirreadall()
	root.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestTraversalBlocked(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(filepath.Dir(dir), "secret.txt")
	os.WriteFile(secret, []byte("secret"), 0o644)
	t.Cleanup(func() { os.Remove(secret) })

	addr := serve(t, New(dir, nil))
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	for _, path := range []string{"root/../secret.txt", "root/..", "root/sub/../../secret.txt"} {
		if _, err := fsys.Open(path, plan9.OREAD); err == nil {
			t.Fatalf("traversal %s succeeded", path)
		}
	}
}

func TestGateDeniesWrites(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "f.txt"), []byte("x"), 0o644)
	gate := func(user string) error {
		if user != "owner@box" {
			return errors.New("workspace is private")
		}
		return nil
	}
	addr := serve(t, New(dir, gate))
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	// unauthenticated dev attach is denied on writes
	fid, err := fsys.Open("root/f.txt", plan9.OWRITE)
	if err == nil {
		fid.Close()
		t.Fatal("write passed the gate")
	}
	// reads stay open
	if got := readFile(t, fsys, "root/f.txt"); got != "x" {
		t.Fatalf("read = %q", got)
	}
}
