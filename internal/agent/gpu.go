package agent

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Skills03/universal-computer/internal/nine"
)

// AllocTTL is how long a GPU allocation lasts before it is reclaimed.
const AllocTTL = 30 * time.Minute

// GPU is one allocatable device.
type GPU struct {
	mu    sync.Mutex
	ID    int
	Name  string
	owner string
	since time.Time
}

func (g *GPU) state() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.owner != "" && time.Since(g.since) > AllocTTL {
		g.owner = "" // expired allocation reclaimed
	}
	if g.owner == "" {
		return "free\n"
	}
	return fmt.Sprintf("owner %s %d\n", g.owner, g.since.Unix())
}

func (g *GPU) alloc(name string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.owner != "" && time.Since(g.since) <= AllocTTL {
		return fmt.Errorf("gpu %d busy: owner %s", g.ID, g.owner)
	}
	g.owner = name
	g.since = time.Now()
	return nil
}

func (g *GPU) free() {
	g.mu.Lock()
	g.owner = ""
	g.mu.Unlock()
}

// command applies one ctl write: alloc <name> | free.
func (g *GPU) command(text string) error {
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "alloc":
			name := "unknown"
			if len(fields) > 1 {
				name = fields[1]
			}
			if err := g.alloc(name); err != nil {
				return err
			}
		case "free":
			g.free()
		default:
			return fmt.Errorf("usage: alloc <name> | free")
		}
	}
	return nil
}

// node is the device's directory: ctl and load files.
func (g *GPU) node(gate func(user string) error) *nine.Dir {
	d := nine.NewDir(0o755)
	d.Add("load", nine.NewStaticFile("load", 0o444, []byte("{\"util\": 0}\n")))
	ctl := nine.NewFile("ctl", 0o666,
		func() int64 { return int64(len(g.state())) },
		func(p []byte, off int64) (int, error) {
			b := []byte(g.state())
			if off >= int64(len(b)) {
				return 0, nil
			}
			return copy(p, b[off:]), nil
		})
	ctl.Writer = func(p []byte, off int64) (int, error) {
		return len(p), g.command(string(p))
	}
	ctl.Gate = gate
	d.Add("ctl", ctl)
	return d
}

// GPUTree is the /gpu directory: one subdir per device.
func GPUTree(devices []*GPU, gate func(user string) error) nine.Node {
	d := nine.NewDir(0o555)
	for _, g := range devices {
		d.AddDir(strconv.Itoa(g.ID), g.node(gate))
	}
	return d
}

// enumerateGPU returns the machine's GPU devices.
func enumerateGPU() []*GPU { return platformGPUs() }
