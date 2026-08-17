//go:build linux

package agent

import (
	"os"
	"path/filepath"
	"strings"
)

// platformGPUs enumerates NVIDIA devices from procfs. Each device becomes
// /gpu/<id>/ with its own ctl and load files.
func platformGPUs() []*GPU {
	infos, err := filepath.Glob("/proc/driver/nvidia/gpus/*/information")
	if err != nil || len(infos) == 0 {
		return nil
	}
	var out []*GPU
	for i, path := range infos {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		name := "nvidia"
		for _, line := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(line, "Model:"); ok {
				name = strings.TrimSpace(v)
			}
		}
		out = append(out, &GPU{ID: i, Name: name})
	}
	return out
}
