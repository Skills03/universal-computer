package run

import (
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"9fans.net/go/plan9"
	"9fans.net/go/plan9/client"

	"github.com/Skills03/universal-computer/internal/nine"
)

func echoCmd() string {
	if runtime.GOOS == "windows" {
		return "cmd /c echo hello"
	}
	return "/bin/echo hello"
}

func sleepCmd() string {
	if runtime.GOOS == "windows" {
		return "ping -n 30 127.0.0.1"
	}
	return "/bin/sleep 30"
}

func serveRun(t *testing.T, svc *Service) string {
	t.Helper()
	root := nine.NewDir(0o555)
	if err := root.Add("run", svc.Tree()); err != nil {
		t.Fatal(err)
	}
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

func submit(t *testing.T, fsys *client.Fsys, spec string) string {
	t.Helper()
	fid, err := fsys.Open("run/new", plan9.ORDWR)
	if err != nil {
		t.Fatalf("open run/new: %v", err)
	}
	defer fid.Close()
	if _, err := fid.Write([]byte(spec)); err != nil {
		t.Fatalf("write spec: %v", err)
	}
	buf := make([]byte, 64)
	n, err := fid.Read(buf)
	if err != nil {
		t.Fatalf("read job id: %v", err)
	}
	return strings.TrimSpace(string(buf[:n]))
}

func TestParseSpec(t *testing.T) {
	spec, err := ParseSpec("image=oci://debian:latest\ncmd=/bin/echo hi\ndetach=1\nenv=FOO=bar\nns=9.9.9.9:5641\n")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Image != "oci://debian:latest" || spec.Cmd != "/bin/echo hi" || !spec.Detach || len(spec.Env) != 1 {
		t.Fatalf("spec = %+v", spec)
	}
	if spec.NS != "9.9.9.9:5641" {
		t.Fatalf("ns = %q", spec.NS)
	}
	if _, err := ParseSpec("image=oci://x\n"); err == nil {
		t.Fatal("expected cmd required error")
	}
}

func TestParseMem(t *testing.T) {
	cases := map[string]int64{
		"8G":   8 << 30,
		"512M": 512 << 20,
		"1K":   1 << 10,
		"42":   42,
		" 2G ": 2 << 30,
	}
	for in, want := range cases {
		got, err := parseMem(in)
		if err != nil || got != want {
			t.Fatalf("parseMem(%q) = %d, %v (want %d)", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "abc", "12X"} {
		if _, err := parseMem(bad); err == nil {
			t.Fatalf("parseMem(%q) should fail", bad)
		}
	}
}

func TestParseSpecResources(t *testing.T) {
	spec, err := ParseSpec("cmd=x\ncores=4\nmem=8G\ngpu=1\n")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Cores != 4 || spec.Mem != 8<<30 || spec.GPU != 1 {
		t.Fatalf("spec = %+v", spec)
	}
	for _, bad := range []string{"cmd=x\ncores=abc\n", "cmd=x\nmem=nope\n", "cmd=x\ngpu=x\n"} {
		if _, err := ParseSpec(bad); err == nil {
			t.Fatalf("ParseSpec(%q) should fail", bad)
		}
	}
}

func TestJobEnv(t *testing.T) {
	spec, err := ParseSpec("cmd=/bin/echo hi\nns=10.0.0.1:5641\nenv=A=B\n")
	if err != nil {
		t.Fatal(err)
	}
	env := JobEnv(spec)
	has := func(kv string) bool {
		for _, e := range env {
			if e == kv {
				return true
			}
		}
		return false
	}
	if !has("C9_NAMESPACE=10.0.0.1:5641") || !has("A=B") {
		t.Fatalf("env = %v", env)
	}
	plain, _ := ParseSpec("cmd=/bin/echo hi\n")
	for _, e := range JobEnv(plain) {
		if strings.HasPrefix(e, "C9_NAMESPACE=") {
			t.Fatalf("unexpected ns env: %v", e)
		}
	}
}

func TestSubmitWaitStdout(t *testing.T) {
	svc := New("testnode")
	addr := serveRun(t, svc)
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	jobID := submit(t, fsys, "cmd="+echoCmd()+"\n")
	if jobID == "" {
		t.Fatal("no job id")
	}
	if got := readAll(t, fsys, "run/"+jobID+"/where"); got != "testnode\n" {
		t.Fatalf("where = %q", got)
	}
	if got := readAll(t, fsys, "run/"+jobID+"/wait"); got != "done 0\n" {
		t.Fatalf("wait = %q", got)
	}
	if got := readAll(t, fsys, "run/"+jobID+"/status"); got != "done\n" {
		t.Fatalf("status = %q", got)
	}
	if got := readAll(t, fsys, "run/"+jobID+"/stdout"); !strings.Contains(got, "hello") {
		t.Fatalf("stdout = %q", got)
	}
	// the job dir is listed under /run
	root, err := fsys.Open("run", plan9.OREAD)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := root.Dirreadall()
	root.Close()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Name == jobID {
			found = true
		}
	}
	if !found {
		t.Fatalf("job %s not in run listing: %+v", jobID, entries)
	}
}

func TestKill(t *testing.T) {
	svc := New("testnode")
	addr := serveRun(t, svc)
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	jobID := submit(t, fsys, "cmd="+sleepCmd()+"\n")

	// wait until it is actually running
	for i := 0; i < 50; i++ {
		if readAll(t, fsys, "run/"+jobID+"/status") == "running\n" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if readAll(t, fsys, "run/"+jobID+"/status") != "running\n" {
		t.Fatalf("job never started: %q", readAll(t, fsys, "run/"+jobID+"/status"))
	}

	kill, err := fsys.Open("run/"+jobID+"/kill", plan9.OWRITE)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kill.Write([]byte("die")); err != nil {
		t.Fatalf("kill write: %v", err)
	}
	kill.Close()

	if got := readAll(t, fsys, "run/"+jobID+"/wait"); !strings.HasPrefix(got, "killed ") {
		t.Fatalf("wait after kill = %q", got)
	}
}
