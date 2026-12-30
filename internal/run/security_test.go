package run

import (
	"encoding/json"
	"testing"
	"time"
)

func TestJobEnvDoesNotInheritHostSecrets(t *testing.T) {
	t.Setenv("C9_TEST_SECRET", "must-not-leak")
	spec := &Spec{Env: []string{"VISIBLE=1"}, NS: "server"}
	env := JobEnv(spec)
	for _, entry := range env {
		if entry == "C9_TEST_SECRET=must-not-leak" {
			t.Fatal("host secret inherited by job")
		}
	}
	if len(env) != 2 || env[0] != "VISIBLE=1" || env[1] != "C9_NAMESPACE=server" {
		t.Fatalf("unexpected environment: %v", env)
	}
}

func TestOCIConfigUsesNonRootUserAndIsolatedNetwork(t *testing.T) {
	job := &Job{id: 1, spec: &Spec{Cmd: "echo hi"}}
	cfg, err := ociConfig(job, "/tmp/bundle", "/tmp/ws")
	if err != nil {
		t.Fatal(err)
	}
	var spec ociSpec
	if err := json.Unmarshal(cfg, &spec); err != nil {
		t.Fatal(err)
	}
	if spec.Process.User.UID != 65534 || spec.Process.User.GID != 65534 {
		t.Fatalf("container runs as root: %+v", spec.Process.User)
	}
	for _, namespace := range spec.Linux.Namespaces {
		if namespace.Type == "network" {
			return
		}
	}
	t.Fatal("container shares host network")
}

func TestParseSpecTimeout(t *testing.T) {
	spec, err := ParseSpec("cmd=echo hi\ntimeout=2s\n")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Timeout != 2*time.Second {
		t.Fatalf("timeout = %v", spec.Timeout)
	}
	if _, err := ParseSpec("cmd=echo hi\ntimeout=-1s\n"); err == nil {
		t.Fatal("negative timeout accepted")
	}
}

func TestProcessBackendTimeout(t *testing.T) {
	job := &Job{
		spec:   &Spec{Cmd: "python -c time.sleep(5)", Timeout: 20 * time.Millisecond},
		stdout: newStream(1024), stderr: newStream(1024), done: make(chan struct{}),
	}
	started := time.Now()
	_, err := (processBackend{}).Run(job)
	if err == nil {
		t.Fatal("runaway process completed")
	}
	if time.Since(started) > 2*time.Second {
		t.Fatal("process was not killed by deadline")
	}
}
