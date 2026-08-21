// Package agent builds the node's resource tree: the machine's capabilities
// and live state exposed as 9P files.
package agent

import (
	"encoding/json"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"

	"github.com/Skills03/universal-computer/internal/identity"
	"github.com/Skills03/universal-computer/internal/nine"
	"github.com/Skills03/universal-computer/internal/run"
)

// Version is the c9 protocol/agent version, published in specs.
const Version = "0"

type specs struct {
	Name    string   `json:"name"`
	Cores   int      `json:"cores"`
	Mem     uint64   `json:"mem"`
	Disk    uint64   `json:"disk"`
	GPU     []string `json:"gpu"`
	OS      string   `json:"os"`
	Arch    string   `json:"arch"`
	Version string   `json:"version"`
}

type sample struct {
	MemTotal uint64  `json:"mem_total"`
	MemUsed  uint64  `json:"mem_used"`
	CPU      float64 `json:"cpu_percent"`
	At       int64   `json:"at"`
}

// Options configures the node tree.
type Options struct {
	Devices  []*GPU
	Registry string
	Runtime  string
	Logf     func(string, ...any)
	// PolicyTTL is the pool-membership cache lifetime; nil defaults to
	// 10s, &0 disables caching (tests).
	PolicyTTL *time.Duration
}

// New returns the root of the node tree for the given identity and port.
func New(id *identity.Identity, port int) *nine.Dir {
	return NewWithDevices(id, port, enumerateGPU())
}

// NewWithDevices builds the node tree with an explicit GPU set (tests).
func NewWithDevices(id *identity.Identity, port int, devices []*GPU) *nine.Dir {
	return NewWithOptions(id, port, Options{Devices: devices})
}

// NewWithOptions builds the full node tree with capability enforcement.
func NewWithOptions(id *identity.Identity, port int, opts Options) *nine.Dir {
	root := nine.NewDir(0o555)
	pol := newPolicy(id.Name, opts.Registry, opts.Logf)
	if opts.PolicyTTL != nil {
		pol.ttl = *opts.PolicyTTL
	}

	specsFile := nine.NewStaticFile("specs", 0o444, SpecsJSONWith(id, opts.Devices))
	if err := root.Add("specs", specsFile); err != nil {
		panic(err)
	}
	if err := root.Add("addr", nine.NewStaticFile("addr", 0o444, []byte(Addrs(port)))); err != nil {
		panic(err)
	}
	if err := root.Add("who", nine.NewStaticFile("who", 0o444, []byte(who(id)))); err != nil {
		panic(err)
	}
	if err := root.Add("ctl", pol.ctlNode()); err != nil {
		panic(err)
	}
	sampler := newSampler()
	size, read := loadSource(sampler)
	if err := root.Add("load", nine.NewFile("load", 0o444, size, read)); err != nil {
		panic(err)
	}
	if err := root.Add("gpu", GPUTree(opts.Devices, pol.Allow)); err != nil {
		panic(err)
	}

	cores := runtime.NumCPU()
	totalMem := uint64(0)
	if v, err := mem.VirtualMemory(); err == nil {
		totalMem = v.Total
	}
	cpuQ := &Quota{
		Name:  "cpu",
		Unit:  "cores",
		Limit: float64(cores),
		Usage: func() float64 { return sampler.cpuFraction() * float64(cores) },
	}
	memQ := &Quota{
		Name:  "mem",
		Unit:  "bytes",
		Limit: float64(totalMem),
		Usage: func() float64 { return sampler.memUsed() },
	}
	if err := root.AddDir("cpu", quotaDir(cpuQ, pol.Allow)); err != nil {
		panic(err)
	}
	if err := root.AddDir("mem", quotaDir(memQ, pol.Allow)); err != nil {
		panic(err)
	}

	svc := run.New(id.Name)
	svc.SetAuthorizer(pol.Allow)
	if err := applyRuntime(svc, opts.Runtime); err != nil {
		panic(err)
	}
	svc.SetLimiter(func(spec *run.Spec) error {
		if spec.Cores > 0 && spec.Cores > int(cpuQ.Limit) {
			return fmt.Errorf("cpu quota: want %d cores, limit %g", spec.Cores, cpuQ.Limit)
		}
		if spec.Mem > 0 && spec.Mem > int64(memQ.Limit) {
			return fmt.Errorf("mem quota: want %d bytes, limit %g", spec.Mem, memQ.Limit)
		}
		if spec.GPU > 0 && spec.GPU > len(opts.Devices) {
			return fmt.Errorf("gpu quota: want %d, have %d", spec.GPU, len(opts.Devices))
		}
		return nil
	})
	if err := root.Add("run", svc.Tree()); err != nil {
		panic(err)
	}
	return root
}

// SpecsJSON returns the machine's capability description.
func SpecsJSON(id *identity.Identity) []byte {
	return SpecsJSONWith(id, enumerateGPU())
}

// SpecsJSONWith is SpecsJSON with an explicit device list.
func SpecsJSONWith(id *identity.Identity, devices []*GPU) []byte {
	b, _ := json.MarshalIndent(collectSpecs(id, devices), "", "  ")
	return b
}

// Addrs returns the node's dial addresses as Plan 9-style lines.
func Addrs(port int) string {
	var lines []string
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			as, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range as {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.To4() == nil {
					continue
				}
				lines = append(lines, fmt.Sprintf("tcp!%s!%d", ip, port))
			}
		}
	}
	lines = append(lines, fmt.Sprintf("tcp!127.0.0.1!%d", port))
	return strings.Join(lines, "\n") + "\n"
}

func collectSpecs(id *identity.Identity, devices []*GPU) specs {
	s := specs{
		Name:    id.Name,
		Cores:   runtime.NumCPU(),
		GPU:     []string{},
		OS:      runtime.GOOS + "/" + runtime.GOARCH,
		Arch:    runtime.GOARCH,
		Version: Version,
	}
	for _, g := range devices {
		s.GPU = append(s.GPU, g.Name)
	}
	if v, err := mem.VirtualMemory(); err == nil {
		s.Mem = v.Total
	}
	if d, err := disk.Usage("/"); err == nil {
		s.Disk = d.Total
	}
	return s
}

func who(id *identity.Identity) string {
	return fmt.Sprintf("name=%s\nuser=%s\nmachine=%s\npubkey=%s\n",
		id.Name, id.User, id.Machine, id.Fingerprint())
}

// sampler holds a shared, cached sample of machine load, refreshed every
// two seconds so concurrent readers never block on collection.
type sampler struct {
	mu     sync.Mutex
	last   sample
	lastAt time.Time
}

func newSampler() *sampler { return &sampler{} }

func (s *sampler) get() sample {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.lastAt) > 2*time.Second {
		s.last, s.lastAt = collectLoad(), time.Now()
	}
	return s.last
}

func (s *sampler) cpuFraction() float64 { return s.get().CPU / 100 }
func (s *sampler) memUsed() float64     { return float64(s.get().MemUsed) }

// loadSource returns size/read closures for the live /load file.
func loadSource(s *sampler) (func() int64, func(p []byte, off int64) (int, error)) {
	return func() int64 {
			b, _ := json.MarshalIndent(s.get(), "", "  ")
			return int64(len(b))
		}, func(p []byte, off int64) (int, error) {
			b, _ := json.MarshalIndent(s.get(), "", "  ")
			if off >= int64(len(b)) {
				return 0, nil
			}
			return copy(p, b[off:]), nil
		}
}

func collectLoad() sample {
	s := sample{At: time.Now().Unix()}
	if v, err := mem.VirtualMemory(); err == nil {
		s.MemTotal = v.Total
		s.MemUsed = v.Used
	}
	if p, err := cpu.Percent(500*time.Millisecond, false); err == nil && len(p) > 0 {
		s.CPU = p[0]
	}
	return s
}
