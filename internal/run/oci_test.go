package run

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestOCIConfig(t *testing.T) {
	j := &Job{
		id: 7,
		spec: &Spec{
			Cmd:   "/bin/python3 train.py",
			WD:    "models",
			Cores: 2,
			Mem:   8 << 30,
			NS:    "127.0.0.1:5641",
		},
	}
	cfg, err := ociConfig(j, "/tmp/bundle", "/tmp/ws")
	if err != nil {
		t.Fatal(err)
	}
	var spec ociSpec
	if err := json.Unmarshal(cfg, &spec); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if spec.Version != "1.0.2" {
		t.Fatalf("version = %q", spec.Version)
	}
	if len(spec.Process.Args) != 2 || spec.Process.Args[0] != "/bin/python3" {
		t.Fatalf("args = %v", spec.Process.Args)
	}
	if spec.Process.Cwd != "/ws/models" {
		t.Fatalf("cwd = %q", spec.Process.Cwd)
	}
	if !spec.Root.Readonly {
		t.Fatal("rootfs should be readonly")
	}
	hasEnv := false
	for _, e := range spec.Process.Env {
		if e == "C9_NAMESPACE=127.0.0.1:5641" {
			hasEnv = true
		}
	}
	if !hasEnv {
		t.Fatalf("env = %v", spec.Process.Env)
	}
	var ws *ociMount
	for i := range spec.Mounts {
		if spec.Mounts[i].Destination == "/ws" {
			ws = &spec.Mounts[i]
		}
	}
	if ws == nil || ws.Source != "/tmp/ws" || ws.Type != "bind" {
		t.Fatalf("ws mount missing: %+v", spec.Mounts)
	}
	if spec.Linux.Resources == nil ||
		spec.Linux.Resources.CPU.Quota != 200000 ||
		spec.Linux.Resources.Memory.Limit != 8<<30 {
		t.Fatalf("resources = %+v", spec.Linux.Resources)
	}
	if spec.Linux.Namespaces[0].Type != "pid" {
		t.Fatalf("namespaces = %+v", spec.Linux.Namespaces)
	}
}

func TestOCIConfigDefaults(t *testing.T) {
	j := &Job{id: 1, spec: &Spec{Cmd: "echo hi"}}
	cfg, err := ociConfig(j, "/b", "/w")
	if err != nil {
		t.Fatal(err)
	}
	var spec ociSpec
	json.Unmarshal(cfg, &spec)
	if spec.Process.Cwd != "/ws" {
		t.Fatalf("cwd = %q", spec.Process.Cwd)
	}
	if spec.Linux.Resources != nil {
		t.Fatal("unexpected resources with no quotas")
	}
	if _, err := ociConfig(&Job{id: 2, spec: &Spec{Cmd: ""}}, "/b", "/w"); err == nil {
		t.Fatal("empty cmd accepted")
	}
}

var _ = strings.TrimSpace
