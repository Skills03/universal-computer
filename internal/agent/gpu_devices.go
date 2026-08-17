//go:build !linux

package agent

// platformGPUs returns the machine's GPUs. On platforms without GPU
// enumeration the list is empty; Linux has its own implementation.
func platformGPUs() []*GPU { return nil }
