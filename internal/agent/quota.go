package agent

import (
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/Skills03/universal-computer/internal/nine"
)

// Quota tracks one resource's limit and usage. Enforcement is admission
// control in the run service: specs requesting more than the limit are
// rejected. On Linux the same numbers feed cgroup-backed runc slices.
type Quota struct {
	mu    sync.Mutex
	Name  string
	Unit  string
	Limit float64
	Usage func() float64
}

func (q *Quota) state() string {
	q.mu.Lock()
	limit := q.Limit
	usageFn := q.Usage
	q.mu.Unlock()
	usage := 0.0
	if usageFn != nil {
		usage = usageFn()
	}
	return fmt.Sprintf("usage=%g limit=%g %s\n", usage, limit, q.Unit)
}

// ctlNode is the quota control file: read reports usage and limit, writes
// set the limit (limit=<n>).
func (q *Quota) ctlNode(gate func(user string) error) *nine.File {
	f := nine.NewFile("ctl", 0o622,
		func() int64 { return int64(len(q.state())) },
		func(p []byte, off int64) (int, error) {
			b := []byte(q.state())
			if off >= int64(len(b)) {
				return 0, nil
			}
			return copy(p, b[off:]), nil
		})
	f.Writer = func(p []byte, off int64) (int, error) {
		return len(p), q.command(string(p))
	}
	f.Gate = gate
	return f
}

func (q *Quota) command(text string) error {
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("usage: limit=<n>")
		}
		switch strings.TrimSpace(k) {
		case "limit":
			n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if err != nil {
				return err
			}
			q.mu.Lock()
			q.Limit = n
			q.mu.Unlock()
		default:
			return fmt.Errorf("unknown field %q", k)
		}
	}
	return nil
}

// quotaDir is a directory containing just the ctl file.
func quotaDir(q *Quota, gate func(user string) error) *nine.Dir {
	d := nine.NewDir(0o755)
	d.Add("ctl", q.ctlNode(gate))
	return d
}
