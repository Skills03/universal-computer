//go:build linux

package run

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// RuncBackend runs jobs in OCI containers via runc: the workspace is
// bind-mounted at /ws inside the container, quotas become cgroup limits,
// and oci:// images are pulled with skopeo into the bundle rootfs.
type RuncBackend struct{}

// pullImage resolves oci://name into the bundle rootfs via skopeo.
func pullImage(image, rootfs string) error {
	if _, err := exec.LookPath("skopeo"); err != nil {
		return fmt.Errorf("image %s: skopeo not installed (apt install skopeo)", image)
	}
	cmd := exec.Command("skopeo", "copy", "docker://"+image, "dir:"+rootfs)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("skopeo copy %s: %v: %s", image, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// runcCmd builds the runc invocation, escalating with sudo when the
// agent runs unprivileged (the common studio/CI case).
func runcCmd(ctx context.Context, args ...string) *exec.Cmd {
	if os.Geteuid() == 0 {
		return exec.CommandContext(ctx, "runc", args...)
	}
	return exec.CommandContext(ctx, "sudo", append([]string{"-n", "runc"}, args...)...)
}

// Run executes the job in a container and returns its exit code.
func (RuncBackend) Run(j *Job) (int, error) {
	ctx := context.Background()
	if j.spec.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, j.spec.Timeout)
		defer cancel()
	}
	id := fmt.Sprintf("c9job-%d", j.ID())
	bundle, err := os.MkdirTemp("", "c9bundle-*")
	if err != nil {
		return -1, err
	}
	defer os.RemoveAll(bundle)
	rootfs := filepath.Join(bundle, "rootfs")
	if err := os.MkdirAll(rootfs, 0o755); err != nil {
		return -1, err
	}

	// namespace propagation: the submitter's workspace becomes /ws
	wsDir := ""
	if j.spec.NS != "" {
		staged, err := stageIn(j.spec.NS, j.spec.NSKey)
		if err != nil {
			return -1, fmt.Errorf("namespace: %w", err)
		}
		defer stageBack(j, staged)
		wsDir = staged
	} else {
		wsDir, err = os.MkdirTemp("", "c9ws-*")
		if err != nil {
			return -1, err
		}
		defer os.RemoveAll(wsDir)
	}

	if image := strings.TrimPrefix(j.spec.Image, "oci://"); image != "" {
		if err := pullImage(image, rootfs); err != nil {
			return -1, err
		}
	}
	cfg, err := ociConfig(j, bundle, wsDir)
	if err != nil {
		return -1, err
	}
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), cfg, 0o644); err != nil {
		return -1, err
	}

	cmd := runcCmd(ctx, "run", "--bundle", bundle, id)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return -1, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return -1, err
	}
	if err := cmd.Start(); err != nil {
		return -1, fmt.Errorf("runc: %w", err)
	}
	j.setProc(cmd)
	j.setStatus(StatusRunning)
	go copyStream(j.stdout, stdout)
	go copyStream(j.stderr, stderr)
	err = cmd.Wait()
	runcCmd(ctx, "delete", "-f", id).Run()
	code := cmd.ProcessState.ExitCode()
	return code, err
}

// Kill terminates the container and removes it.
func (RuncBackend) Kill(j *Job) {
	j.mu.Lock()
	proc := j.proc
	j.mu.Unlock()
	if proc != nil && proc.Process != nil {
		proc.Process.Kill()
	}
	runcCmd(context.Background(), "delete", "-f", fmt.Sprintf("c9job-%d", j.ID())).Run()
}
