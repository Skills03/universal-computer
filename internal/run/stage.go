package run

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"9fans.net/go/plan9"
	"9fans.net/go/plan9/client"

	"github.com/Skills03/universal-computer/internal/trust"
)

// dialNS connects to the submitter's namespace. With nskey (always present
// in production submits), the connection is TLS and the server's identity
// is verified; without it, plain 9P (dev/testing).
func dialNS(ns, nskey string) (*client.Fsys, error) {
	if nskey != "" {
		key, err := base64.StdEncoding.DecodeString(nskey)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("namespace: bad nskey")
		}
		return trust.DialNS(ns, ed25519.PublicKey(key))
	}
	return client.Mount("tcp", ns)
}

// stageIn mirrors the submitter's namespace workspace (ns:/ws) into a
// fresh local directory and returns its path. A namespace without a
// /ws is fine: the job runs against an empty workspace.
func stageIn(ns, nskey string) (string, error) {
	staged, err := os.MkdirTemp("", "c9ws-*")
	if err != nil {
		return "", err
	}
	fsys, err := dialNS(ns, nskey)
	if err != nil {
		os.RemoveAll(staged)
		return "", err
	}
	defer fsys.Close()
	if _, err := fsys.Stat("/ws"); err != nil {
		return staged, nil // no workspace in this namespace
	}
	if err := copyFrom9P(fsys, "/ws", staged); err != nil {
		os.RemoveAll(staged)
		return "", err
	}
	return staged, nil
}

// copyFrom9P recursively mirrors a 9P directory into a local path.
func copyFrom9P(fsys *client.Fsys, src, dst string) error {
	fid, err := fsys.Open(src, plan9.OREAD)
	if err != nil {
		return err
	}
	entries, err := fid.Dirreadall()
	fid.Close()
	if err != nil {
		return err
	}
	for _, e := range entries {
		srcPath := src + "/" + e.Name
		dstPath := filepath.Join(dst, e.Name)
		if e.Mode&plan9.DMDIR != 0 {
			if err := os.MkdirAll(dstPath, 0o755); err != nil {
				return err
			}
			if err := copyFrom9P(fsys, srcPath, dstPath); err != nil {
				return err
			}
			continue
		}
		f, err := fsys.Open(srcPath, plan9.OREAD)
		if err != nil {
			return err
		}
		out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			f.Close()
			return err
		}
		buf := make([]byte, 64*1024)
		for {
			n, err := f.Read(buf)
			if n > 0 {
				if _, werr := out.Write(buf[:n]); werr != nil {
					f.Close()
					out.Close()
					return werr
				}
			}
			if err != nil {
				break
			}
			if n == 0 {
				break
			}
		}
		f.Close()
		out.Close()
	}
	return nil
}

// stageBack uploads workspace changes made by the job. New or modified
// files are written back over 9P; deletions are not propagated.
// Failures are reported on the job's stderr, not returned.
func stageBack(j *Job, staged string) {
	if err := stageBackErr(j.spec.NS, j.spec.NSKey, staged); err != nil {
		j.stderr.Write([]byte(fmt.Sprintf("c9: workspace sync-back failed: %v\n", err)))
	}
}

func stageBackErr(ns, nskey, staged string) error {
	fsys, err := dialNS(ns, nskey)
	if err != nil {
		return err
	}
	defer fsys.Close()
	return copyTo9P(fsys, "/ws", staged, "/ws")
}

// copyTo9P walks a local tree and writes new or changed files into the
// remote 9P directory.
func copyTo9P(fsys *client.Fsys, remoteDir, local, remoteRoot string) error {
	entries, err := os.ReadDir(local)
	if err != nil {
		return err
	}
	for _, e := range entries {
		localPath := filepath.Join(local, e.Name())
		remotePath := remoteDir + "/" + e.Name()
		if e.IsDir() {
			if err := ensureRemoteDir(fsys, remotePath); err != nil {
				return err
			}
			if err := copyTo9P(fsys, remotePath, localPath, remoteRoot); err != nil {
				return err
			}
			continue
		}
		fi, err := os.Stat(localPath)
		if err != nil {
			continue
		}
		if !needsUpload(fsys, remotePath, fi) {
			continue
		}
		data, err := os.ReadFile(localPath)
		if err != nil {
			continue
		}
		if err := writeRemoteFile(fsys, remotePath, data); err != nil {
			return err
		}
	}
	return nil
}

func needsUpload(fsys *client.Fsys, remotePath string, fi os.FileInfo) bool {
	remote, err := fsys.Stat(remotePath)
	if err != nil {
		return true // new file
	}
	return remote.Length != uint64(fi.Size()) ||
		remote.Mtime != uint32(fi.ModTime().Unix())
}

func ensureRemoteDir(fsys *client.Fsys, remotePath string) error {
	if _, err := fsys.Stat(remotePath); err == nil {
		return nil
	}
	dir, name := split9PPath(remotePath)
	parent, err := fsys.Open(dir, plan9.OREAD)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Create(name, plan9.OREAD, plan9.DMDIR|0o755)
}

func writeRemoteFile(fsys *client.Fsys, remotePath string, data []byte) error {
	dir, name := split9PPath(remotePath)
	parent, err := fsys.Open(dir, plan9.OREAD)
	if err != nil {
		return err
	}
	defer parent.Close()
	fid, err := parent.Walk(name)
	if err != nil {
		if err := parent.Create(name, plan9.OWRITE, 0o644); err != nil {
			return err
		}
		fid, err = parent.Walk(name)
		if err != nil {
			return err
		}
	}
	defer fid.Close()
	if err := fid.Open(plan9.OWRITE | plan9.OTRUNC); err != nil {
		return err
	}
	if _, err := fid.Write(data); err != nil {
		return err
	}
	return nil
}

func split9PPath(p string) (string, string) {
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return "/", p[1:]
	}
	return p[:i], p[i+1:]
}

var _ = io.EOF
