package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Skills03/universal-computer/internal/identity"
)

// ship brings a machine online in one command:
//
//	c9 ship ssh://user@host [-name folder]
//	c9 ship down <folder>
//	c9 ship list
//
// It builds the linux binary if needed, installs it via the system ssh,
// starts the node agent, and holds SSH tunnels (registry + agent +
// namespace) so the machine appears as a folder under /. Ctrl+C takes it
// offline. All authentication goes through the system ssh (agent, keys,
// known_hosts), so whatever makes `ssh user@host` work makes this work.
func ship(args []string) error {
	// subcommands
	if len(args) > 0 {
		switch args[0] {
		case "down":
			if len(args) != 2 {
				return fmt.Errorf("usage: c9 ship down <folder>")
			}
			return shipDown(args[1])
		case "list":
			for _, st := range listShipStates() {
				fmt.Printf("%-20s %s (tunnel %d)\n", st.Folder, st.Target, st.LPort)
			}
			return nil
		}
	}

	fs := flag.NewFlagSet("ship", flag.ExitOnError)
	name := fs.String("name", "", "folder name for the machine (default: derived from the host)")
	regPort := fs.Int("regport", 5642, "local registry port (the login's embedded registry)")
	remotePort := fs.Int("rport", 5645, "remote agent port (unprivileged)")
	remoteMport := fs.Int("rmport", 5661, "remote namespace port")
	startPort := fs.Int("lport", 5690, "first local tunnel port to try")
	fs.Parse(args)
	targets := fs.Args()
	if len(targets) == 2 && targets[0] == "ssh" {
		targets = targets[1:]
	}
	if len(targets) != 1 {
		return fmt.Errorf("usage: c9 ship ssh://user@host  (or: c9 ship user@host)")
	}

	target := targets[0]
	if !strings.Contains(target, "@") {
		return fmt.Errorf("ssh url needs a user: ssh://user@host")
	}
	_, host, _ := parseSSHURL(target)
	folder := *name
	if folder == "" {
		folder = defaultName(host)
	}

	// clean up a previous ship of this machine (or its orphaned tunnels)
	if _, ok := loadShipState(folder); ok {
		log.Printf("cleaning up previous ship of %s", folder)
		_ = shipDown(folder)
	}

	// sanity: the local login (registry) must be reachable
	if conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", *regPort)); err != nil {
		return fmt.Errorf("no local registry on port %d: run c9 login first", *regPort)
	} else {
		conn.Close()
	}

	bin, err := linuxBinary()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(bin)
	if err != nil {
		return err
	}

	log.Printf("installing c9 on %s (%d bytes)", target, len(data))
	// any previous agent (orphaned by a dead ship or laptop) must stop
	// before the binary is overwritten
	_ = execSSH(target, nil, "pkill -f '[.]c9/c9 login' || true; sleep 1; echo ok")
	if err := execSSH(target, bytes.NewReader(data),
		"mkdir -p ~/.c9 && cat > ~/.c9/c9 && chmod +x ~/.c9/c9"); err != nil {
		return err
	}
	_ = execSSH(target, nil, "~/.c9/c9 key generate || true")

	lport, err := freePort(*startPort)
	if err != nil {
		return err
	}

	// clean stale sshd port forwards left by a dead tunnel session
	// (remote sshd may keep them for a long time)
	cleanup := fmt.Sprintf(
		"sudo -n ss -tlnp 2>/dev/null | grep -E ':(%d|5641)[[:space:]]' | "+
			"grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u | "+
			"xargs -r -n1 sudo -n kill 2>/dev/null; echo cleaned", *regPort)
	_ = execSSH(target, nil, cleanup)

	// one ssh child holds all tunnels: remote -> local registry and
	// namespace, local -> remote agent; restarted on transient deaths
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var tunnel *exec.Cmd
	startTunnel := func() (*exec.Cmd, chan error) {
		t := exec.Command("ssh", "-N",
			"-o", "BatchMode=yes",
			"-o", "ConnectTimeout=15",
			"-o", "ExitOnForwardFailure=yes",
			"-o", "ServerAliveInterval=30",
			"-o", "ServerAliveCountMax=3",
			"-R", fmt.Sprintf("%d:127.0.0.1:%d", *regPort, *regPort),
			"-R", "5641:127.0.0.1:5641",
			"-L", fmt.Sprintf("%d:127.0.0.1:%d", lport, *remotePort),
			target)
		t.Stderr = os.Stderr
		done := make(chan error, 1)
		if err := t.Start(); err != nil {
			done <- err
			return t, done
		}
		go func() { done <- t.Wait() }()
		return t, done
	}

	tunnelDied := make(chan error, 1)
	go func() {
		for attempt := 0; attempt < 3; attempt++ {
			t, done := startTunnel()
			tunnel = t
			err := <-done
			if ctx.Err() != nil {
				return
			}
			if attempt < 2 {
				// remote sshd needs time to release stale forwards,
				// and rate-limits rapid reconnects: wait it out
				time.Sleep(15 * time.Second)
				continue
			}
			tunnelDied <- err
			return
		}
	}()

	// start the node agent on the machine
	remoteCmd := fmt.Sprintf(
		"nohup ~/.c9/c9 login -no-shell -no-registry -name %s "+
			"-addr 127.0.0.1:%d -registry 127.0.0.1:%d "+
			"-port %d -mport %d > ~/.c9/login.log 2>&1 &",
		folder, lport, *regPort, *remotePort, *remoteMport)
	if err := execSSH(target, nil, remoteCmd); err != nil {
		if tunnel != nil {
			tunnel.Process.Kill()
		}
		return err
	}

	st := &shipState{
		Target: target, Folder: folder, LPort: lport,
		RPort: *remotePort, RMport: *remoteMport, RegPort: *regPort,
		TunnelPID: tunnel.Process.Pid,
		ShipPID:   os.Getpid(),
	}
	if err := saveShipState(st); err != nil {
		log.Printf("state save failed: %v", err)
	}

	log.Printf("online as /%s (agent tunnel tcp!127.0.0.1!%d)", folder, lport)
	log.Printf("tunnels held by this process; Ctrl+C (or c9 ship down %s) takes the machine offline", folder)

	select {
	case <-ctx.Done():
		log.Printf("taking %s offline", folder)
	case err := <-tunnelDied:
		removeShipState(folder)
		return fmt.Errorf("tunnel died: %v — %s is offline", err, folder)
	}
	_ = execSSH(target, nil, "pkill -f '[.]c9/c9 login' || true")
	_ = execSSH(target, nil, cleanup)
	if tunnel != nil {
		tunnel.Process.Kill()
		tunnel.Wait()
	}
	removeShipState(folder)
	return nil
}

// shipDown takes a shipped machine offline, cleaning up both sides.
func shipDown(folder string) error {
	st, ok := loadShipState(folder)
	if !ok {
		return fmt.Errorf("%s is not shipped (c9 ship list)", folder)
	}
	cleanup := fmt.Sprintf(
		"sudo -n ss -tlnp 2>/dev/null | grep -E ':(%d|5641)[[:space:]]' | "+
			"grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u | "+
			"xargs -r -n1 sudo -n kill 2>/dev/null; echo cleaned", st.RegPort)
	_ = execSSH(st.Target, nil, "pkill -f '[.]c9/c9 login' || true")
	_ = execSSH(st.Target, nil, cleanup)
	if st.ShipPID > 0 && st.ShipPID != os.Getpid() {
		killProcess(st.ShipPID)
	}
	killProcess(st.TunnelPID)
	if pid := pidOnPort(st.LPort); pid > 0 && pid != st.TunnelPID {
		killProcess(pid)
	}
	removeShipState(folder)
	return nil
}

// parseSSHURL splits ssh://user@host[:port] (the scheme is optional).
func parseSSHURL(u string) (user, host, port string) {
	u = strings.TrimPrefix(u, "ssh://")
	port = "22"
	if at := strings.LastIndex(u, "@"); at >= 0 {
		user = u[:at]
		u = u[at+1:]
	}
	if i := strings.LastIndex(u, ":"); i >= 0 {
		host, port = u[:i], u[i+1:]
	} else {
		host = u
	}
	return user, host, port
}

// defaultName derives the folder name from an ssh host.
func defaultName(host string) string {
	host = strings.TrimSuffix(host, ".")
	if strings.HasPrefix(host, "ssh.") {
		host = strings.TrimPrefix(host, "ssh.")
	}
	if ip := net.ParseIP(host); ip == nil {
		if i := strings.Index(host, "."); i > 0 {
			host = host[:i]
		}
	}
	if host == "" {
		host = "remote"
	}
	return host
}

// linuxBinary returns a path to a linux/amd64 c9 binary, cross-compiling
// when the local build isn't already that target. The result is cached in
// ~/.c9/cache keyed by the hash of the running binary, so ships after the
// first are instant and don't need the Go toolchain.
func linuxBinary() (string, error) {
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		self, err := os.Executable()
		if err != nil {
			return "", err
		}
		return self, nil
	}
	cacheBin := filepath.Join(cacheDir(), "c9-linux")
	cacheHash := filepath.Join(cacheDir(), "c9-linux.sha256")

	self, err := os.Executable()
	if err == nil {
		if h, err := fileSHA256(self); err == nil {
			if cached, err := os.ReadFile(cacheHash); err == nil && strings.TrimSpace(string(cached)) == h {
				if _, err := os.Stat(cacheBin); err == nil {
					return cacheBin, nil // cache hit
				}
			}
			target, err := crossBuild()
			if err != nil {
				return "", err
			}
			if err := os.MkdirAll(cacheDir(), 0o700); err == nil {
				if copyFile(target, cacheBin) == nil {
					os.WriteFile(cacheHash, []byte(h), 0o600)
				}
			}
			return cacheBin, nil
		}
	}
	return crossBuild()
}

func cacheDir() string {
	return filepath.Join(identity.Home(), ".c9", "cache")
}

// crossBuild compiles the linux/amd64 binary into a fresh temp file.
func crossBuild() (string, error) {
	if _, err := exec.LookPath("go"); err != nil {
		return "", fmt.Errorf("go toolchain not found and no cached linux binary: run c9 ship once from a machine with Go")
	}
	out, err := os.MkdirTemp("", "c9ship-*")
	if err != nil {
		return "", err
	}
	target := filepath.Join(out, "c9-linux")
	cmd := exec.Command("go", "build", "-o", target, "./cmd/c9")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64")
	if dir := moduleDir(); dir != "" {
		cmd.Dir = dir
	}
	buildOut, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("cross-compile: %v: %s", err, strings.TrimSpace(string(buildOut)))
	}
	return target, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// moduleDir locates the c9 module root so `go build ./cmd/c9` works from
// any cwd inside the module.
func moduleDir() string {
	cmd := exec.Command("go", "list", "-m", "-f", "{{.Dir}}")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func freePort(start int) (int, error) {
	for p := start; p < start+50; p++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			ln.Close()
			return p, nil
		}
	}
	return 0, fmt.Errorf("no free port from %d", start)
}

// execSSH runs a command on the remote via the system ssh. stdin, when
// given, is piped to the remote command.
func execSSH(target string, stdin io.Reader, remoteCmd string) error {
	cmd := exec.Command("ssh",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=15",
		target, remoteCmd)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if len(out) > 0 {
			return fmt.Errorf("ssh: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return fmt.Errorf("ssh: %w", err)
	}
	return nil
}
