//go:build linux

package agent

import (
	"fmt"

	"c9/internal/run"
)

// applyRuntime selects the job execution backend.
func applyRuntime(svc *run.Service, name string) error {
	switch name {
	case "", "process":
		return nil
	case "runc":
		svc.SetBackend(run.RuncBackend{})
		return nil
	}
	return fmt.Errorf("unknown runtime %q (process, runc)", name)
}
