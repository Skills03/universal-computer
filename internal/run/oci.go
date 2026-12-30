package run

import (
	"encoding/json"
	"fmt"
	"strings"
)

// OCI bundle generation: pure data, unit-testable on every platform.

type ociSpec struct {
	Version string     `json:"ociVersion"`
	Process *ociProc   `json:"process"`
	Root    *ociRoot   `json:"root"`
	Mounts  []ociMount `json:"mounts"`
	Linux   *ociLinux  `json:"linux,omitempty"`
}

type ociProc struct {
	Terminal bool     `json:"terminal"`
	User     ociUser  `json:"user"`
	Args     []string `json:"args"`
	Env      []string `json:"env"`
	Cwd      string   `json:"cwd"`
}

type ociUser struct {
	UID uint32 `json:"uid"`
	GID uint32 `json:"gid"`
}

type ociRoot struct {
	Path     string `json:"path"`
	Readonly bool   `json:"readonly"`
}

type ociMount struct {
	Destination string   `json:"destination"`
	Type        string   `json:"type"`
	Source      string   `json:"source"`
	Options     []string `json:"options,omitempty"`
}

type ociLinux struct {
	Namespaces []ociNamespace `json:"namespaces,omitempty"`
	Resources  *ociResources  `json:"resources,omitempty"`
}

type ociNamespace struct {
	Type string `json:"type"`
	Path string `json:"path,omitempty"`
}

type ociResources struct {
	Memory *ociMemory `json:"memory,omitempty"`
	CPU    *ociCPU    `json:"cpu,omitempty"`
}

type ociMemory struct {
	Limit int64 `json:"limit"`
}

type ociCPU struct {
	Quota  int64 `json:"quota"`
	Period int64 `json:"period"`
}

// ociConfig builds the container configuration: the workspace bind-mounted
// at /ws, quotas from the spec, and no network namespace (jobs reach the
// submitter's namespace for staging directly).
func ociConfig(j *Job, bundle, wsDir string) ([]byte, error) {
	fields := strings.Fields(j.spec.Cmd)
	if len(fields) == 0 {
		return nil, fmt.Errorf("empty command")
	}
	cwd := "/ws"
	if j.spec.WD != "" {
		cwd = "/ws/" + j.spec.WD
	}
	mounts := []ociMount{
		{Destination: "/proc", Type: "proc", Source: "proc"},
		{Destination: "/dev", Type: "tmpfs", Source: "tmpfs",
			Options: []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
		{Destination: "/dev/pts", Type: "devpts", Source: "devpts",
			Options: []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"}},
		{Destination: "/dev/shm", Type: "tmpfs", Source: "shm",
			Options: []string{"nosuid", "noexec", "nodev", "mode=1777", "size=65536k"}},
		{Destination: "/sys", Type: "sysfs", Source: "sysfs",
			Options: []string{"nosuid", "noexec", "nodev", "ro"}},
		{Destination: "/ws", Type: "bind", Source: wsDir,
			Options: []string{"rbind", "rw"}},
	}
	spec := &ociSpec{
		Version: "1.0.2",
		Process: &ociProc{
			Terminal: false,
			User:     ociUser{UID: 65534, GID: 65534},
			Args:     fields,
			Env:      JobEnv(j.spec),
			Cwd:      cwd,
		},
		Root:   &ociRoot{Path: "rootfs", Readonly: true},
		Mounts: mounts,
		Linux: &ociLinux{
			Namespaces: []ociNamespace{
				{Type: "pid"}, {Type: "ipc"}, {Type: "uts"}, {Type: "mount"}, {Type: "network"},
			},
		},
	}
	resources := &ociResources{}
	has := false
	if j.spec.Mem > 0 {
		resources.Memory = &ociMemory{Limit: j.spec.Mem}
		has = true
	}
	if j.spec.Cores > 0 {
		resources.CPU = &ociCPU{Quota: int64(j.spec.Cores) * 100000, Period: 100000}
		has = true
	}
	if has {
		spec.Linux.Resources = resources
	}
	_ = bundle
	return json.MarshalIndent(spec, "", "  ")
}
