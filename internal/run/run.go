// Package run implements the execution service: jobs as namespaced files.
// Submitting a spec to /run/new creates /run/<id>/ with status, spec, where,
// stdout, stderr, wait, and kill files.
package run

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"9fans.net/go/plan9"

	"github.com/Skills03/universal-computer/internal/nine"
)

// Status values.
const (
	StatusPending = "pending"
	StatusRunning = "running"
	StatusDone    = "done"
	StatusFailed  = "failed"
	StatusKilled  = "killed"
)

// Spec is a submitted job description (key=value lines).
type Spec struct {
	Image   string
	Cmd     string
	Env     []string
	Detach  bool
	Cores   int
	Mem     int64
	GPU     int
	NS      string // the submitter's namespace server (host:port)
	NSKey   string // base64 of the namespace server's identity key
	WD      string // working directory inside the staged workspace
	Timeout time.Duration
	Raw     string
}

// parseMem parses sizes like 8G, 512M, or plain bytes.
func parseMem(v string) (int64, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, fmt.Errorf("empty size")
	}
	mult := int64(1)
	switch v[len(v)-1] {
	case 'G', 'g':
		mult = 1 << 30
		v = v[:len(v)-1]
	case 'M', 'm':
		mult = 1 << 20
		v = v[:len(v)-1]
	case 'K', 'k':
		mult = 1 << 10
		v = v[:len(v)-1]
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return 0, err
	}
	return n * mult, nil
}

// ParseSpec parses key=value lines. cmd is required.
func ParseSpec(s string) (*Spec, error) {
	spec := &Spec{Raw: s}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("bad spec line %q", line)
		}
		switch strings.TrimSpace(k) {
		case "image":
			spec.Image = v
		case "cmd":
			spec.Cmd = v
		case "env":
			spec.Env = append(spec.Env, v)
		case "detach":
			spec.Detach = v == "1" || v == "true"
		case "cores":
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("cores: %v", err)
			}
			spec.Cores = n
		case "mem":
			n, err := parseMem(v)
			if err != nil {
				return nil, fmt.Errorf("mem: %v", err)
			}
			spec.Mem = n
		case "gpu":
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("gpu: %v", err)
			}
			spec.GPU = n
		case "ns":
			spec.NS = strings.TrimSpace(v)
		case "nskey":
			spec.NSKey = strings.TrimSpace(v)
		case "wd":
			spec.WD = strings.Trim(strings.TrimSpace(v), "/")
		case "timeout":
			duration, err := time.ParseDuration(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("timeout: %v", err)
			}
			if duration <= 0 {
				return nil, fmt.Errorf("timeout must be positive")
			}
			spec.Timeout = duration
		}
	}
	if spec.Cmd == "" {
		return nil, fmt.Errorf("spec: cmd required")
	}
	return spec, nil
}

// Job is one submitted unit of work.
type Job struct {
	id     int
	spec   *Spec
	where  string
	stdout *stream
	stderr *stream
	done   chan struct{}

	mu     sync.Mutex
	status string
	exit   int
	proc   *exec.Cmd
	killed bool
}

// ID returns the job id.
func (j *Job) ID() int { return j.id }

// Status returns the current status string.
func (j *Job) Status() string {
	j.mu.Lock()
	s := j.status
	j.mu.Unlock()
	return s
}

// Done is closed when the job reaches a terminal state.
func (j *Job) Done() <-chan struct{} { return j.done }

// Wait blocks until the job ends and returns its status and exit code.
func (j *Job) Wait() (string, int) {
	<-j.done
	j.mu.Lock()
	s, e := j.status, j.exit
	j.mu.Unlock()
	return s, e
}

func (j *Job) setProc(cmd *exec.Cmd) {
	j.mu.Lock()
	j.proc = cmd
	j.mu.Unlock()
}

func (j *Job) setStatus(s string) {
	j.mu.Lock()
	j.status = s
	j.mu.Unlock()
}

func (j *Job) finish(code int) {
	j.mu.Lock()
	switch {
	case j.killed:
		j.status = StatusKilled
	case code == 0:
		j.status = StatusDone
	default:
		j.status = StatusFailed
	}
	j.exit = code
	j.mu.Unlock()
	j.stdout.Close()
	j.stderr.Close()
	close(j.done)
}

// Service is the /run directory backend: it holds jobs and submits them.
type Service struct {
	mu         sync.Mutex
	jobs       map[int]*Job
	next       int
	where      string
	backend    Backend
	limiter    func(*Spec) error
	authorizer func(user string) error
}

// New creates a run service. where is the node name jobs run on.
func New(where string) *Service {
	return &Service{
		jobs:    make(map[int]*Job),
		next:    1,
		where:   where,
		backend: processBackend{},
	}
}

// SetBackend replaces the execution backend (tests, or runc on Linux).
func (s *Service) SetBackend(b Backend) { s.backend = b }

// SetLimiter installs an admission check run on every submit.
func (s *Service) SetLimiter(l func(*Spec) error) { s.limiter = l }

// SetAuthorizer installs the capability check for submits and kills.
func (s *Service) SetAuthorizer(a func(user string) error) { s.authorizer = a }

// authorize implements nine.Gate for the service's files.
func (s *Service) authorize(user string) error {
	if s.authorizer == nil {
		return nil
	}
	return s.authorizer(user)
}

// Submit starts a job and returns it. Admission (quota) failures are
// returned before any job exists.
func (s *Service) Submit(spec *Spec) (*Job, error) {
	if s.limiter != nil {
		if err := s.limiter(spec); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	j := &Job{
		id:     s.next,
		spec:   spec,
		where:  s.where,
		stdout: newStream(256 * 1024),
		stderr: newStream(256 * 1024),
		done:   make(chan struct{}),
		status: StatusPending,
	}
	s.next++
	s.jobs[j.id] = j
	backend := s.backend
	s.mu.Unlock()
	go func() {
		code, _ := backend.Run(j)
		j.finish(code)
	}()
	return j, nil
}

// Kill terminates a job (idempotent).
func (s *Service) Kill(id int) error {
	s.mu.Lock()
	j := s.jobs[id]
	backend := s.backend
	s.mu.Unlock()
	if j == nil {
		return nine.ErrNotFound
	}
	j.mu.Lock()
	j.killed = true
	j.mu.Unlock()
	backend.Kill(j)
	return nil
}

// Job returns a job by id, or nil.
func (s *Service) Job(id int) *Job {
	s.mu.Lock()
	j := s.jobs[id]
	s.mu.Unlock()
	return j
}

// Tree returns the /run directory node.
func (s *Service) Tree() nine.Node {
	return &runDir{svc: s, qid: nine.NextQid(plan9.QTDIR), newF: &submitFile{svc: s, qid: nine.NextQid(plan9.QTFILE)}}
}
