//go:build !linux

package agent

import (
	"fmt"

	"c9/internal/run"
)

// applyRuntime selects the job execution backend. Only the process
// backend exists off Linux.
func applyRuntime(_ *run.Service, name string) error {
	switch name {
	case "", "process":
		return nil
	}
	return fmt.Errorf("unknown runtime %q (process)", name)
}
