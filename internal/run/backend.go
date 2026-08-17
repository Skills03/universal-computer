package run

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// JobEnv returns the environment for the job's process: the machine
// environment plus the spec's env entries, and C9_NAMESPACE when the
// submitter's namespace was propagated with the submit.
func JobEnv(spec *Spec) []string {
	env := append(os.Environ(), spec.Env...)
	if spec.NS != "" {
		env = append(env, "C9_NAMESPACE="+spec.NS)
	}
	return env
}

// Backend executes jobs. The process backend runs commands directly;
// a Linux build can provide a runc backend with container isolation.
type Backend interface {
	// Run executes the job and returns its exit code.
	Run(j *Job) (int, error)
	// Kill terminates the job.
	Kill(j *Job)
}

// processBackend runs the job's command as a plain process, streaming
// output into the job's streams. No isolation: for dev machines.
type processBackend struct{}

func (processBackend) Run(j *Job) (int, error) {
	fields := strings.Fields(j.spec.Cmd)
	if len(fields) == 0 {
		return -1, fmt.Errorf("empty command")
	}
	cmd := exec.Command(fields[0], fields[1:]...)
	cmd.Env = JobEnv(j.spec)
	// namespace propagation: stage the submitter's workspace and run
	// inside it, then sync changes back
	if j.spec.NS != "" {
		staged, err := stageIn(j.spec.NS, j.spec.NSKey)
		if err != nil {
			return -1, fmt.Errorf("namespace: %w", err)
		}
		defer stageBack(j, staged)
		cmd.Dir = staged
		if j.spec.WD != "" {
			cmd.Dir = filepath.Join(staged, filepath.FromSlash(j.spec.WD))
		}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return -1, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return -1, err
	}
	if err := cmd.Start(); err != nil {
		return -1, err
	}
	j.setProc(cmd)
	j.setStatus(StatusRunning)
	go copyStream(j.stdout, stdout)
	go copyStream(j.stderr, stderr)
	err = cmd.Wait()
	code := cmd.ProcessState.ExitCode()
	return code, err
}

func (processBackend) Kill(j *Job) {
	j.mu.Lock()
	proc := j.proc
	j.mu.Unlock()
	if proc != nil && proc.Process != nil {
		proc.Process.Kill()
	}
}

func copyStream(dst *stream, src interface{ Read([]byte) (int, error) }) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			dst.Write(buf[:n])
		}
		if err != nil {
			return
		}
	}
}
