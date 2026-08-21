package agent

import (
	"net"
	"strings"
	"testing"
	"time"

	"9fans.net/go/plan9"
	"9fans.net/go/plan9/client"

	"github.com/Skills03/universal-computer/internal/identity"
	"github.com/Skills03/universal-computer/internal/nine"
)

func testID(t *testing.T) *identity.Identity {
	t.Helper()
	return &identity.Identity{User: "t", Machine: "m", Name: "t@m", Key: testKey(t)}
}

func testKey(t *testing.T) []byte {
	t.Helper()
	return make([]byte, 64)
}

func serveAgent(t *testing.T, root *nine.Dir) string {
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
		nine.Serve(conn, root)
	}()
	return ln.Addr().String()
}

func readAll(t *testing.T, fsys *client.Fsys, path string) string {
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

func writeAll(t *testing.T, fsys *client.Fsys, path, content string) error {
	fid, err := fsys.Open(path, plan9.OWRITE)
	if err != nil {
		return err
	}
	defer fid.Close()
	_, err = fid.Write([]byte(content))
	return err
}

func TestGPUAllocation(t *testing.T) {
	devices := []*GPU{{ID: 0, Name: "fake0"}, {ID: 1, Name: "fake1"}}
	root := NewWithDevices(testID(t), 564, devices)
	addr := serveAgent(t, root)
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	if got := readAll(t, fsys, "gpu/0/ctl"); got != "free\n" {
		t.Fatalf("initial state = %q", got)
	}
	if err := writeAll(t, fsys, "gpu/0/ctl", "alloc rishabh@box\n"); err != nil {
		t.Fatalf("alloc: %v", err)
	}
	if got := readAll(t, fsys, "gpu/0/ctl"); !strings.HasPrefix(got, "owner rishabh@box ") {
		t.Fatalf("state after alloc = %q", got)
	}
	if err := writeAll(t, fsys, "gpu/0/ctl", "alloc sanjeev@box\n"); err == nil {
		t.Fatal("second alloc should fail")
	}
	// gpu 1 is still free
	if got := readAll(t, fsys, "gpu/1/ctl"); got != "free\n" {
		t.Fatalf("gpu1 state = %q", got)
	}
	if err := writeAll(t, fsys, "gpu/0/ctl", "free\n"); err != nil {
		t.Fatalf("free: %v", err)
	}
	if got := readAll(t, fsys, "gpu/0/ctl"); got != "free\n" {
		t.Fatalf("state after free = %q", got)
	}
	// specs lists the devices
	if got := readAll(t, fsys, "specs"); !strings.Contains(got, "fake0") {
		t.Fatalf("specs = %q", got)
	}
}

func TestGPUExpiry(t *testing.T) {
	devices := []*GPU{{ID: 0, Name: "fake0"}}
	root := NewWithDevices(testID(t), 564, devices)
	addr := serveAgent(t, root)
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	if err := writeAll(t, fsys, "gpu/0/ctl", "alloc someone\n"); err != nil {
		t.Fatal(err)
	}
	// backdate the allocation past the TTL
	devices[0].mu.Lock()
	devices[0].since = time.Now().Add(-AllocTTL - time.Minute)
	devices[0].mu.Unlock()
	if got := readAll(t, fsys, "gpu/0/ctl"); got != "free\n" {
		t.Fatalf("expired allocation not reclaimed: %q", got)
	}
}

func TestQuotaAdmission(t *testing.T) {
	root := NewWithDevices(testID(t), 564, nil)
	addr := serveAgent(t, root)
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	// shrink the cpu quota below one core
	if err := writeAll(t, fsys, "cpu/ctl", "limit=0.5\n"); err != nil {
		t.Fatalf("set limit: %v", err)
	}
	got := readAll(t, fsys, "cpu/ctl")
	if !strings.Contains(got, "limit=0.5") {
		t.Fatalf("cpu ctl = %q", got)
	}
	// a job asking for 4 cores must be rejected at admission
	fid, err := fsys.Open("run/new", plan9.ORDWR)
	if err != nil {
		t.Fatal(err)
	}
	fid.Write([]byte("cmd=cmd /c echo x\ncores=4\n"))
	buf := make([]byte, 256)
	if _, err := fid.Read(buf); err == nil {
		fid.Close()
		t.Fatal("over-quota job was accepted")
	}
	fid.Close()
	// restore the quota and the job goes through
	if err := writeAll(t, fsys, "cpu/ctl", "limit=16\n"); err != nil {
		t.Fatal(err)
	}
	fid, err = fsys.Open("run/new", plan9.ORDWR)
	if err != nil {
		t.Fatal(err)
	}
	fid.Write([]byte("cmd=cmd /c echo x\ncores=4\n"))
	n, err := fid.Read(buf)
	fid.Close()
	if err != nil {
		t.Fatalf("in-quota job rejected: %v", err)
	}
	if string(buf[:n]) == "" {
		t.Fatal("no job id")
	}
}

func TestQuotaCtlErrors(t *testing.T) {
	root := NewWithDevices(testID(t), 564, nil)
	addr := serveAgent(t, root)
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	for _, bad := range []string{"garbage\n", "limit=abc\n", "other=1\n"} {
		fid, err := fsys.Open("cpu/ctl", plan9.OWRITE)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fid.Write([]byte(bad)); err == nil {
			fid.Close()
			t.Fatalf("cpu/ctl accepted %q", bad)
		}
		fid.Close()
	}
}

func TestGPUCtlErrors(t *testing.T) {
	devices := []*GPU{{ID: 0, Name: "fake0"}}
	root := NewWithDevices(testID(t), 564, devices)
	addr := serveAgent(t, root)
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	fid, err := fsys.Open("gpu/0/ctl", plan9.OWRITE)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fid.Write([]byte("bogus\n")); err == nil {
		t.Fatal("gpu ctl accepted bogus command")
	}
	fid.Close()
}

func TestNodeCtlTokens(t *testing.T) {
	pol := newPolicy("owner@box", "", nil)
	f := pol.ctlNode()

	// owner-only gate
	if err := f.Gate("intruder@box"); err == nil {
		t.Fatal("ctl gate allowed a non-owner")
	}
	if err := f.Gate("owner@box"); err != nil {
		t.Fatal(err)
	}

	if err := pol.command("token sanjeev@box\n"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pol.tokensText(), "sanjeev@box") {
		t.Fatalf("tokens = %q", pol.tokensText())
	}
	if err := pol.Allow("sanjeev@box"); err != nil {
		t.Fatalf("token holder denied: %v", err)
	}
	if err := pol.Allow("stranger@box"); err == nil {
		t.Fatal("stranger allowed")
	}
	if err := pol.command("untoken sanjeev@box\n"); err != nil {
		t.Fatal(err)
	}
	if err := pol.Allow("sanjeev@box"); err == nil {
		t.Fatal("untoken failed")
	}
	if err := pol.command("bogus\n"); err == nil {
		t.Fatal("ctl accepted bogus command")
	}
}

func TestPolicyBasics(t *testing.T) {
	pol := newPolicy("owner@box", "", nil)
	if err := pol.Allow(""); err != nil {
		t.Fatalf("dev user denied: %v", err)
	}
	if err := pol.Allow("owner@box"); err != nil {
		t.Fatalf("owner denied: %v", err)
	}
	if err := pol.Allow("stranger@box"); err == nil {
		t.Fatal("stranger allowed")
	}
}
