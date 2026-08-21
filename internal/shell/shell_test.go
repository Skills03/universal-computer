package shell

import (
	"bytes"
	"net"
	"runtime"
	"strings"
	"testing"

	"9fans.net/go/plan9"
	"9fans.net/go/plan9/client"

	"github.com/Skills03/universal-computer/internal/nine"
	"github.com/Skills03/universal-computer/internal/run"
)

func serveTree(t *testing.T, root *nine.Dir) string {
	t.Helper()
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
				nine.Serve(conn, root)
			}()
		}
	}()
	return ln.Addr().String()
}

func testTree(t *testing.T) *nine.Dir {
	t.Helper()
	root := nine.NewDir(0o555)
	root.SetCreate(func(name string, perm plan9.Perm) (nine.Node, error) {
		return nine.NewDir(0o755), nil
	})
	docs := nine.NewDir(0o755)
	docs.Add("readme", nine.NewStaticFile("readme", 0o444, []byte("hello c9\n")))
	docs.AddDir("sub", nine.NewDir(0o755))
	root.AddDir("docs", docs)
	root.Add("note", nine.NewMutableFile("note", 0o644))
	svc := run.New("testnode")
	root.Add("run", svc.Tree())
	return root
}

func runScript(t *testing.T, script string) (string, string) {
	t.Helper()
	addr := serveTree(t, testTree(t))
	fsys, err := client.Mount("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	var out, errb bytes.Buffer
	s := New(fsys, "rishabh@box", strings.NewReader(script), &out, &errb)
	if err := s.Run(); err != nil {
		t.Fatalf("run: %v", err)
	}
	return out.String(), errb.String()
}

func echoCmd() string {
	if runtime.GOOS == "windows" {
		return "cmd /c echo hello"
	}
	return "/bin/echo hello"
}

func TestNavigation(t *testing.T) {
	out, _ := runScript(t, `
cd /docs
ls
cat readme
cd ..
cd docs/sub
ls
cd /
ls docs
exit
`)
	if !strings.Contains(out, "readme") || !strings.Contains(out, "hello c9") {
		t.Fatalf("output:\n%s", out)
	}
	if !strings.Contains(out, "sub/") {
		t.Fatalf("subdir missing:\n%s", out)
	}
}

func TestCatAbsolute(t *testing.T) {
	out, _ := runScript(t, "cat /docs/readme\nexit\n")
	if !strings.Contains(out, "hello c9") {
		t.Fatalf("output: %q", out)
	}
}

func TestEchoMkdirRm(t *testing.T) {
	out, _ := runScript(t, `
echo hi there > /note
cat /note
mkdir /newdir
ls /
rm /newdir
ls /
exit
`)
	if !strings.Contains(out, "hi there") {
		t.Fatalf("echo/cat failed:\n%s", out)
	}
	if !strings.Contains(out, "newdir/") {
		t.Fatalf("mkdir failed:\n%s", out)
	}
}

func TestRunJob(t *testing.T) {
	out, errs := runScript(t, "run cmd="+echoCmd()+"\nexit\n")
	if !strings.Contains(out, "hello") {
		t.Fatalf("output: %q errs: %q", out, errs)
	}
	if !strings.Contains(out, "job ") || !strings.Contains(out, "[done") {
		t.Fatalf("job lifecycle missing: %q", out)
	}
}

func TestRunJobRejected(t *testing.T) {
	_, errs := runScript(t, "run cores=abc\nunknowncmd\nexit\n")
	if !strings.Contains(errs, "cores") {
		t.Fatalf("expected spec error: %q", errs)
	}
	if !strings.Contains(errs, "unknown command") {
		t.Fatalf("expected unknown command error: %q", errs)
	}
}

func TestBadCd(t *testing.T) {
	_, errs := runScript(t, "cd /nonexistent\nexit\n")
	if !strings.Contains(errs, "does not exist") {
		t.Fatalf("expected cd error: %q", errs)
	}
}
