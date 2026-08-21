package mount

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"9fans.net/go/plan9"
	"9fans.net/go/plan9/client"

	"github.com/Skills03/universal-computer/internal/agent"
	"github.com/Skills03/universal-computer/internal/identity"
	"github.com/Skills03/universal-computer/internal/nine"
	"github.com/Skills03/universal-computer/internal/registry"
	"github.com/Skills03/universal-computer/internal/trust"
)

func makeID(t *testing.T, name string) *identity.Identity {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &identity.Identity{User: name, Machine: "m", Name: name, Key: key}
}

// serveTree starts nine.Serve on a listener and returns its address.
func serveTree(t *testing.T, root *nine.Dir, ln net.Listener) {
	t.Helper()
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
}

// startRemote starts a full node agent over TLS and registers it.
func startRemote(t *testing.T, id *identity.Identity, regAddr string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, err := trust.ListenTLS(ln, id)
	if err != nil {
		t.Fatal(err)
	}
	noCache := 0 * time.Second
	serveTree(t, agent.NewWithOptions(id, 564, agent.Options{
		Registry:  regAddr,
		PolicyTTL: &noCache,
	}), tlsLn)
	t.Cleanup(func() { tlsLn.Close() })
	addr := ln.Addr().String()
	if err := registry.RegisterOnce(regAddr, id.Name, id.Fingerprint(), string(agent.SpecsJSON(id)), addr); err != nil {
		t.Fatal(err)
	}
	return addr
}

func startRegistry(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	regID := &identity.Identity{User: "reg", Machine: "m", Name: "reg", Key: key}
	tlsLn, err := trust.ListenTLS(ln, regID)
	if err != nil {
		t.Fatal(err)
	}
	serveTree(t, registry.NewTree(""), tlsLn)
	t.Cleanup(func() { tlsLn.Close() })
	return ln.Addr().String()
}

func TestJoinFlow(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	remote := makeID(t, "sanjeev@box")
	local := makeID(t, "rishabh@box")

	regAddr := startRegistry(t)
	startRemote(t, remote, regAddr)

	m := New(local, 564, regAddr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, err := trust.ListenTLS(ln, local)
	if err != nil {
		t.Fatal(err)
	}
	serveTree(t, m.Root(), tlsLn)
	t.Cleanup(func() { ln.Close() })

	// wait for discovery to land
	deadline := time.Now().Add(10 * time.Second)
	for {
		fsys, err := trust.DialNS(ln.Addr().String(), local.Pub())
		if err != nil {
			t.Fatal(err)
		}
		root, err := fsys.Open("/", plan9.OREAD)
		if err != nil {
			fsys.Close()
			t.Fatal(err)
		}
		entries, err := root.Dirreadall()
		root.Close()
		fsys.Close()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, e := range entries {
			if e.Name == remote.Name {
				found = true
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("remote node %s never appeared at / (have %+v)", remote.Name, entries)
		}
		time.Sleep(200 * time.Millisecond)
	}

		fsys, err := trust.DialNS(ln.Addr().String(), local.Pub())
		if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	// trust-on-first-use: the first walk auto-pins, so access just works.
	// the node dir still shows an informational pin file.
	root, err := fsys.Open("/", plan9.OREAD)
	if err != nil {
		t.Fatal(err)
	}
	nodeFid, err := root.Walk(remote.Name)
	if err != nil {
		t.Fatalf("walk %s: %v", remote.Name, err)
	}
	if err := nodeFid.Open(plan9.OREAD); err != nil {
		t.Fatal(err)
	}
	entries, err := nodeFid.Dirreadall()
	nodeFid.Close()
	root.Close()
	if err != nil {
		t.Fatal(err)
	}
	hasPin := false
	for _, e := range entries {
		if e.Name == "pin" {
			hasPin = true
		}
	}
	if !hasPin {
		t.Fatalf("node dir has no pin file: %+v", entries)
	}
	// remote files are readable without any pin dance
	if got := readMountFile(t, fsys, remote.Name+"/load"); got == "" {
		t.Fatal("remote /load unreadable after auto-pin")
	}
	// the pin file reports trust state
	pinState := readMountFile(t, fsys, remote.Name+"/pin")
	if !strings.Contains(pinState, "trusted: trusted") {
		t.Fatalf("pin state = %q", pinState)
	}

	// revoking trust cuts access off
	pin, err := fsys.Open(fmt.Sprintf("%s/pin", remote.Name), plan9.OWRITE|plan9.OTRUNC)
	if err != nil {
		t.Fatalf("open pin: %v", err)
	}
	if _, err := pin.Write([]byte("no\n")); err != nil {
		t.Fatalf("unpin: %v", err)
	}
	pin.Close()
	if _, err := fsys.Open(fmt.Sprintf("%s/load", remote.Name), plan9.OREAD); err == nil {
		t.Fatal("expected pin-broken error after revoking trust")
	}

	// trust again: echo yes > pin
	pin, err = fsys.Open(fmt.Sprintf("%s/pin", remote.Name), plan9.OWRITE|plan9.OTRUNC)
	if err != nil {
		t.Fatalf("open pin: %v", err)
	}
	if _, err := pin.Write([]byte("yes\n")); err != nil {
		t.Fatalf("write pin: %v", err)
	}
	pin.Close()

	// pinned: remote tree is now relayed — read specs through the mount
	specsFid, err := fsys.Open(fmt.Sprintf("%s/specs", remote.Name), plan9.OREAD)
	if err != nil {
		t.Fatalf("open %s/specs: %v", remote.Name, err)
	}
	buf := make([]byte, 4096)
	n, err := specsFid.Read(buf)
	specsFid.Close()
	if err != nil {
		t.Fatalf("read specs: %v", err)
	}
	if want := remote.Name; !strings.Contains(string(buf[:n]), want) {
		t.Fatalf("specs = %q, want name %q", buf[:n], want)
	}

	// relayed dir listing shows the agent's files
	root2, err := fsys.Open("/", plan9.OREAD)
	if err != nil {
		t.Fatal(err)
	}
	nodeFid2, err := root2.Walk(remote.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeFid2.Open(plan9.OREAD); err != nil {
		t.Fatal(err)
	}
	entries, err = nodeFid2.Dirreadall()
	nodeFid2.Close()
	root2.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) < 4 {
		t.Fatalf("relayed entries = %+v", entries)
	}
}

// TestSubmitThroughMount exercises the full story: submit a job via the
// universal root, relayed to the remote agent, and collect its output.
func TestSubmitThroughMount(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	remote := makeID(t, "sanjeev@box")
	local := makeID(t, "rishabh@box")

	regAddr := startRegistry(t)
	startRemote(t, remote, regAddr)

	m := New(local, 564, regAddr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// the namespace is reachable at the mount's own listener
	m.SetNSAddr(ln.Addr().String())
	tlsLn, err := trust.ListenTLS(ln, local)
	if err != nil {
		t.Fatal(err)
	}
	serveTree(t, m.Root(), tlsLn)
	t.Cleanup(func() { ln.Close() })

		fsys, err := trust.DialNS(ln.Addr().String(), local.Pub())
		if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	// wait for discovery and pin the node
	deadline := time.Now().Add(10 * time.Second)
	for {
		root, err := fsys.Open("/", plan9.OREAD)
		if err == nil {
			entries, err := root.Dirreadall()
			root.Close()
			if err == nil {
				for _, e := range entries {
					if e.Name == remote.Name {
						goto discovered
					}
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("remote node never appeared")
		}
		time.Sleep(200 * time.Millisecond)
	}
discovered:
	// capability: submitting to sanjeev requires a shared pool
	pfid, err := fsys.Create("pool", plan9.OREAD, plan9.DMDIR|0o755)
	if err != nil {
		t.Fatalf("mkdir pool: %v", err)
	}
	pfid.Close()
	ctl, err := fsys.Open("pool/ctl", plan9.OWRITE)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.Write([]byte("join " + remote.Name + "\n")); err != nil {
		t.Fatalf("join: %v", err)
	}
	ctl.Close()

	// { echo spec; cat } <> /sanjeev/run/new  — through the relay
	echo := "cmd /c echo hello"
	if runtime.GOOS != "windows" {
		echo = "/bin/echo hello"
	}
	newFid, err := fsys.Open(remote.Name+"/run/new", plan9.ORDWR)
	if err != nil {
		t.Fatalf("open run/new: %v", err)
	}
	if _, err := newFid.Write([]byte("cmd=" + echo + "\n")); err != nil {
		t.Fatalf("write spec: %v", err)
	}
	idbuf := make([]byte, 64)
	n, err := newFid.Read(idbuf)
	newFid.Close()
	if err != nil {
		t.Fatalf("read id: %v", err)
	}
	jobID := strings.TrimSpace(string(idbuf[:n]))
	if jobID == "" {
		t.Fatal("no job id")
	}

	// cat /sanjeev/run/<id>/wait — relayed blocking read until done
	waitFid, err := fsys.Open(fmt.Sprintf("%s/run/%s/wait", remote.Name, jobID), plan9.OREAD)
	if err != nil {
		t.Fatalf("open wait: %v", err)
	}
	wbuf := make([]byte, 64)
	n, err = waitFid.Read(wbuf)
	waitFid.Close()
	if err != nil {
		t.Fatalf("read wait: %v", err)
	}
	if got := string(wbuf[:n]); got != "done 0\n" {
		t.Fatalf("wait = %q", got)
	}

	// cat /sanjeev/run/<id>/stdout — relayed stream
	outFid, err := fsys.Open(fmt.Sprintf("%s/run/%s/stdout", remote.Name, jobID), plan9.OREAD)
	if err != nil {
		t.Fatalf("open stdout: %v", err)
	}
	obuf := make([]byte, 256)
	n, err = outFid.Read(obuf)
	outFid.Close()
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	if !strings.Contains(string(obuf[:n]), "hello") {
		t.Fatalf("stdout = %q", obuf[:n])
	}

	// the job inherited the submitter's namespace: ns= was injected by the
	// mount and recorded in the remote job dir
	if got := readMountFile(t, fsys, remote.Name+"/run/"+jobID+"/ns"); got != ln.Addr().String()+"\n" {
		t.Fatalf("ns = %q", got)
	}
}
// TestPoolFlow exercises the whole pool story: mkdir pool, join members via
// ctl, submit through /pool/run with placement, collect relayed output.
func TestPoolFlow(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	remote := makeID(t, "sanjeev@box")
	local := makeID(t, "rishabh@box")

	regAddr := startRegistry(t)
	remoteAddr := startRemote(t, remote, regAddr)

	m := New(local, 564, regAddr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, err := trust.ListenTLS(ln, local)
	if err != nil {
		t.Fatal(err)
	}
	serveTree(t, m.Root(), tlsLn)
	t.Cleanup(func() { ln.Close() })

		fsys, err := trust.DialNS(ln.Addr().String(), local.Pub())
		if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	// wait for discovery, then pin the remote node (placement needs it)
	deadline := time.Now().Add(10 * time.Second)
	for {
		root, err := fsys.Open("/", plan9.OREAD)
		if err == nil {
			entries, err := root.Dirreadall()
			root.Close()
			if err == nil {
				for _, e := range entries {
					if e.Name == remote.Name {
						goto discovered
					}
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("remote node never appeared")
		}
		time.Sleep(200 * time.Millisecond)
	}
discovered:
	// mkdir pool
	pfid, err := fsys.Create("pool", plan9.OREAD, plan9.DMDIR|0o755)
	if err != nil {
		t.Fatalf("mkdir pool: %v", err)
	}
	pfid.Close()

	if got := readMountFile(t, fsys, "pool/members"); got != local.Name+"\n" {
		t.Fatalf("members = %q", got)
	}

	// join sanjeev via ctl
	ctl, err := fsys.Open("pool/ctl", plan9.OWRITE)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.Write([]byte("join " + remote.Name + "\n")); err != nil {
		t.Fatalf("ctl join: %v", err)
	}
	ctl.Close()
	if got := readMountFile(t, fsys, "pool/members"); got != local.Name+"\n"+remote.Name+"\n" {
		t.Fatalf("members after join = %q", got)
	}

	// submit through the pool: placement picks either member
	echo := "cmd /c echo hello"
	if runtime.GOOS != "windows" {
		echo = "/bin/echo hello"
	}
	newFid, err := fsys.Open("pool/run/new", plan9.ORDWR)
	if err != nil {
		t.Fatalf("open pool/run/new: %v", err)
	}
	newFid.Write([]byte("cmd=" + echo + "\n"))
	idbuf := make([]byte, 64)
	n, err := newFid.Read(idbuf)
	newFid.Close()
	if err != nil {
		t.Fatalf("read pool job id: %v", err)
	}
	jobID := strings.TrimSpace(string(idbuf[:n]))

	where := readMountFile(t, fsys, "pool/run/"+jobID+"/where")
	if where != local.Name+"\n" && where != remote.Name+"\n" {
		t.Fatalf("where = %q", where)
	}
	if got := readMountFile(t, fsys, "pool/run/"+jobID+"/wait"); got != "done 0\n" {
		t.Fatalf("wait = %q", got)
	}
	if got := readMountFile(t, fsys, "pool/run/"+jobID+"/stdout"); !strings.Contains(got, "hello") {
		t.Fatalf("stdout = %q", got)
	}

	// leave self: membership was the capability, leaving revokes it
	ctl, err = fsys.Open("pool/ctl", plan9.OWRITE)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.Write([]byte("leave " + local.Name + "\n")); err != nil {
		t.Fatalf("ctl leave: %v", err)
	}
	ctl.Close()
	if got := readMountFile(t, fsys, "pool/members"); got != remote.Name+"\n" {
		t.Fatalf("members after leave = %q", got)
	}

	// placement must now pick the remote, whose agent must deny us
	newFid, err = fsys.Open("pool/run/new", plan9.ORDWR)
	if err != nil {
		t.Fatal(err)
	}
	newFid.Write([]byte("cmd=" + echo + "\n"))
	_, err = newFid.Read(idbuf)
	newFid.Close()
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("expected capability denial, got %v", err)
	}

	// the remote owner grants us a token (direct, unauthenticated dev conn)
	tconn, err := trust.DialTLS(remote.Name, remoteAddr, remote.Pub())
	if err != nil {
		t.Fatal(err)
	}
	cc, err := client.NewConn(tconn)
	if err != nil {
		t.Fatal(err)
	}
	rfsys, err := cc.Attach(nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	ctlFile, err := rfsys.Open("ctl", plan9.OWRITE)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctlFile.Write([]byte("token " + local.Name + "\n")); err != nil {
		t.Fatalf("grant token: %v", err)
	}
	ctlFile.Close()
	cc.Close()

	// with the token, the pool submit goes through again
	newFid, err = fsys.Open("pool/run/new", plan9.ORDWR)
	if err != nil {
		t.Fatal(err)
	}
	newFid.Write([]byte("cmd=" + echo + "\n"))
	n, err = newFid.Read(idbuf)
	newFid.Close()
	if err != nil {
		t.Fatalf("read pool job id after grant: %v", err)
	}
	jobID = strings.TrimSpace(string(idbuf[:n]))
	if got := readMountFile(t, fsys, "pool/run/"+jobID+"/where"); got != remote.Name+"\n" {
		t.Fatalf("where after grant = %q", got)
	}
	if got := readMountFile(t, fsys, "pool/run/"+jobID+"/wait"); got != "done 0\n" {
		t.Fatalf("wait after grant = %q", got)
	}

	// the pool is listed at /
	root, err := fsys.Open("/", plan9.OREAD)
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
		if e.Name == "pool" {
			found = true
		}
	}
	if !found {
		t.Fatalf("pool not at /: %+v", entries)
	}
}

func readMountFile(t *testing.T, fsys *client.Fsys, path string) string {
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

// TestBrokenPin: a stored pin that conflicts with the node's current key
// must block access even in auto-trust mode (TOFU protects against
// impersonation after a key change).
func TestBrokenPin(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	remote := makeID(t, "sanjeev@box")
	local := makeID(t, "rishabh@box")

	regAddr := startRegistry(t)
	startRemote(t, remote, regAddr)

	// someone planted a wrong pin for sanjeev
	wrong := makeID(t, "mallory@box")
	if err := trust.Pin(remote.Name, wrong.Pub()); err != nil {
		t.Fatal(err)
	}

	m := New(local, 564, regAddr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, err := trust.ListenTLS(ln, local)
	if err != nil {
		t.Fatal(err)
	}
	serveTree(t, m.Root(), tlsLn)
	t.Cleanup(func() { ln.Close() })

		fsys, err := trust.DialNS(ln.Addr().String(), local.Pub())
		if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()

	deadline := time.Now().Add(10 * time.Second)
	for {
		root, err := fsys.Open("/", plan9.OREAD)
		if err == nil {
			entries, err := root.Dirreadall()
			root.Close()
			if err == nil {
				for _, e := range entries {
					if e.Name == remote.Name {
						goto appeared
					}
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("remote node never appeared")
		}
		time.Sleep(200 * time.Millisecond)
	}
appeared:
	if _, err := fsys.Open(remote.Name+"/load", plan9.OREAD); err == nil {
		t.Fatal("access with a broken pin succeeded")
	}
}

// TestNamespaceStaging is the M7 core: a job on a remote node sees the
// submitter's workspace (staged over 9P) and its changes come back.
func TestNamespaceStaging(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	remote := makeID(t, "sanjeev@box")
	local := makeID(t, "rishabh@box")

	ws := t.TempDir()
	os.WriteFile(filepath.Join(ws, "data.txt"), []byte("hello from ws\n"), 0o644)

	regAddr := startRegistry(t)
	remoteAddr := startRemote(t, remote, regAddr)

	m := New(local, 564, regAddr)
	if err := m.SetWorkspace(ws); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, err := trust.ListenTLS(ln, local)
	if err != nil {
		t.Fatal(err)
	}
	serveTree(t, m.Root(), tlsLn)
	t.Cleanup(func() { ln.Close() })
	m.SetNSAddr(ln.Addr().String())

	// submit directly to the remote agent (dev attach) with ns= pointing
	// at this mount's namespace
	tconn, err := trust.DialTLS(remote.Name, remoteAddr, remote.Pub())
	if err != nil {
		t.Fatal(err)
	}
	cc, err := client.NewConn(tconn)
	if err != nil {
		t.Fatal(err)
	}
	rfsys, err := cc.Attach(nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()

	submit := func(spec string) string {
		fid, err := rfsys.Open("run/new", plan9.ORDWR)
		if err != nil {
			t.Fatalf("open run/new: %v", err)
		}
		fid.Write([]byte(spec))
		buf := make([]byte, 64)
		n, err := fid.Read(buf)
		fid.Close()
		if err != nil {
			t.Fatalf("submit: %v", err)
		}
		return strings.TrimSpace(string(buf[:n]))
	}
	waitDone := func(id string) string {
		wf, err := rfsys.Open("run/"+id+"/wait", plan9.OREAD)
		if err != nil {
			t.Fatalf("open wait: %v", err)
		}
		buf := make([]byte, 64)
		n, err := wf.Read(buf)
		wf.Close()
		if err != nil {
			t.Fatalf("wait: %v", err)
		}
		return string(buf[:n])
	}
	readStdout := func(id string) string {
		sf, err := rfsys.Open("run/"+id+"/stdout", plan9.OREAD)
		if err != nil {
			t.Fatalf("open stdout: %v", err)
		}
		buf := make([]byte, 4096)
		n, err := sf.Read(buf)
		sf.Close()
		if err != nil {
			t.Fatalf("stdout: %v", err)
		}
		return string(buf[:n])
	}

	// job 1: reads a file that only exists in the submitter's workspace
	cat := "cat data.txt"
	if runtime.GOOS == "windows" {
		cat = "cmd /c type data.txt"
	}
	nsSpec := "ns=" + ln.Addr().String() + "\nnskey=" + base64.StdEncoding.EncodeToString(local.Pub()) + "\n"
	id := submit("cmd=" + cat + "\n" + nsSpec)
	if got := waitDone(id); got != "done 0\n" {
		t.Fatalf("job1 = %q", got)
	}
	if got := readStdout(id); !strings.Contains(got, "hello from ws") {
		t.Fatalf("job1 stdout = %q", got)
	}

	// job 2: creates a file; it must appear back in the workspace
	create := "touch out.txt"
	if runtime.GOOS == "windows" {
		create = "cmd /c type nul > out.txt"
	}
	id = submit("cmd=" + create + "\n" + nsSpec)
	if got := waitDone(id); got != "done 0\n" {
		t.Fatalf("job2 = %q", got)
	}
	if _, err := os.Stat(filepath.Join(ws, "out.txt")); err != nil {
		t.Fatalf("job's file not synced back: %v", err)
	}
}
