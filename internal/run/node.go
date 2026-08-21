package run

import (
	"fmt"
	"sort"
	"strconv"
	"time"

	"9fans.net/go/plan9"

	"github.com/Skills03/universal-computer/internal/nine"
)

// runDir is the /run directory: the "new" file plus one dir per job.
type runDir struct {
	svc  *Service
	qid  plan9.Qid
	newF *submitFile
}

func (d *runDir) Qid() plan9.Qid { return d.qid }

func (d *runDir) Stat(name string) plan9.Dir {
	now := uint32(time.Now().Unix())
	return plan9.Dir{Qid: d.qid, Mode: plan9.DMDIR | 0o555, Atime: now, Mtime: now, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
}

func (d *runDir) Lookup(name string) (nine.Node, error) {
	if name == "new" {
		return d.newF, nil
	}
	id, err := strconv.Atoi(name)
	if err != nil {
		return nil, nine.ErrNotFound
	}
	j := d.svc.Job(id)
	if j == nil {
		return nil, nine.ErrNotFound
	}
	return newJobDir(d.svc, j), nil
}

func (d *runDir) Entries() ([]plan9.Dir, error) {
	out := []plan9.Dir{d.newF.Stat("new")}
	d.svc.mu.Lock()
	ids := make([]int, 0, len(d.svc.jobs))
	for id := range d.svc.jobs {
		ids = append(ids, id)
	}
	jobs := make(map[int]*Job, len(d.svc.jobs))
	for id, j := range d.svc.jobs {
		jobs[id] = j
	}
	d.svc.mu.Unlock()
	sort.Ints(ids)
	for _, id := range ids {
		out = append(out, newJobDir(d.svc, jobs[id]).Stat(strconv.Itoa(id)))
	}
	return out, nil
}

func (d *runDir) Read(p []byte, off int64) (int, error)  { return 0, nine.ErrIsDir }
func (d *runDir) Write(p []byte, off int64) (int, error) { return 0, nine.ErrIsDir }
func (d *runDir) Writable() bool                         { return false }
func (d *runDir) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (d *runDir) Remove(name string) error { return nine.ErrPerm }

// submitFile is /run/new. Opening it yields a session: write a spec, then
// read the same fid to receive the job id (the /net/tcp idiom).
type submitFile struct {
	svc *Service
	qid plan9.Qid
}

func (f *submitFile) Qid() plan9.Qid { return f.qid }

func (f *submitFile) Stat(name string) plan9.Dir {
	return plan9.Dir{Qid: f.qid, Mode: 0o666, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
}

func (f *submitFile) Lookup(name string) (nine.Node, error) { return nil, nine.ErrNotFound }
func (f *submitFile) Entries() ([]plan9.Dir, error)         { return nil, nil }
func (f *submitFile) Read(p []byte, off int64) (int, error) { return 0, nine.ErrPerm }
func (f *submitFile) Write(p []byte, off int64) (int, error) {
	return 0, nine.ErrPerm
}
func (f *submitFile) Writable() bool { return true }
func (f *submitFile) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (f *submitFile) Remove(name string) error { return nine.ErrPerm }

// Allow implements nine.Gate: submits require the capability.
func (f *submitFile) Allow(user string) error {
	return f.svc.authorize(user)
}

// Open returns the per-fid submission session.
func (f *submitFile) Open(mode uint8) (nine.Node, error) {
	return &submitSession{svc: f.svc, qid: nine.NextQid(plan9.QTFILE)}, nil
}

type submitSession struct {
	svc  *Service
	qid  plan9.Qid
	buf  []byte
	done bool
	out  []byte
}

func (s *submitSession) Qid() plan9.Qid { return s.qid }

func (s *submitSession) Stat(name string) plan9.Dir {
	d := plan9.Dir{Qid: s.qid, Mode: 0o666, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
	if s.done {
		d.Length = uint64(len(s.out))
	}
	return d
}

func (s *submitSession) Lookup(name string) (nine.Node, error) { return nil, nine.ErrNotFound }
func (s *submitSession) Entries() ([]plan9.Dir, error)         { return nil, nil }

func (s *submitSession) Write(p []byte, off int64) (int, error) {
	if s.done {
		return 0, nine.ErrPerm
	}
	s.buf = append(s.buf, p...)
	return len(p), nil
}

func (s *submitSession) Read(p []byte, off int64) (int, error) {
	if !s.done {
		spec, err := ParseSpec(string(s.buf))
		if err != nil {
			return 0, err
		}
		j, err := s.svc.Submit(spec)
		if err != nil {
			return 0, err
		}
		s.out = []byte(fmt.Sprintf("%d\n", j.ID()))
		s.done = true
	}
	return copy(p, s.out), nil
}

func (s *submitSession) Writable() bool                         { return true }
func (s *submitSession) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (s *submitSession) Remove(name string) error { return nine.ErrPerm }
func (s *submitSession) Close() error             { return nil }

// jobDir is /run/<id>: the job's files.
type jobDir struct {
	svc *Service
	job *Job
	qid plan9.Qid
}

func newJobDir(svc *Service, j *Job) *jobDir {
	return &jobDir{svc: svc, job: j, qid: nine.NextQid(plan9.QTDIR)}
}

var jobFiles = []string{"status", "spec", "where", "ns", "stdout", "stderr", "wait", "kill"}

func (d *jobDir) Qid() plan9.Qid { return d.qid }

func (d *jobDir) Stat(name string) plan9.Dir {
	now := uint32(time.Now().Unix())
	return plan9.Dir{Qid: d.qid, Mode: plan9.DMDIR | 0o555, Atime: now, Mtime: now, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
}

func (d *jobDir) Lookup(name string) (nine.Node, error) {
	switch name {
	case "status":
		return nine.NewFile("status", 0o444,
			func() int64 { return int64(len(d.job.Status()) + 1) },
			func(p []byte, off int64) (int, error) {
				return copyAt(p, []byte(d.job.Status()+"\n"), off), nil
			}), nil
	case "spec":
		return nine.NewStaticFile("spec", 0o444, []byte(d.job.spec.Raw+"\n")), nil
	case "where":
		return nine.NewStaticFile("where", 0o444, []byte(d.job.where+"\n")), nil
	case "ns":
		ns := d.job.spec.NS
		if ns == "" {
			ns = "-"
		}
		return nine.NewStaticFile("ns", 0o444, []byte(ns+"\n")), nil
	case "stdout":
		return &streamFile{stream: d.job.stdout, qid: nine.NextQid(plan9.QTFILE)}, nil
	case "stderr":
		return &streamFile{stream: d.job.stderr, qid: nine.NextQid(plan9.QTFILE)}, nil
	case "wait":
		return &waitFile{job: d.job, qid: nine.NextQid(plan9.QTFILE)}, nil
	case "kill":
		f := nine.NewFile("kill", 0o222, func() int64 { return 0 },
			func(p []byte, off int64) (int, error) { return 0, nil })
		f.Writer = func(p []byte, off int64) (int, error) {
			if err := d.svc.Kill(d.job.ID()); err != nil {
				return 0, err
			}
			return len(p), nil
		}
		f.Gate = func(user string) error { return d.svc.authorize(user) }
		return f, nil
	}
	return nil, nine.ErrNotFound
}

func (d *jobDir) Entries() ([]plan9.Dir, error) {
	out := make([]plan9.Dir, 0, len(jobFiles))
	for _, name := range jobFiles {
		n, err := d.Lookup(name)
		if err != nil {
			continue
		}
		out = append(out, n.Stat(name))
	}
	return out, nil
}

func (d *jobDir) Read(p []byte, off int64) (int, error)  { return 0, nine.ErrIsDir }
func (d *jobDir) Write(p []byte, off int64) (int, error) { return 0, nine.ErrIsDir }
func (d *jobDir) Writable() bool                         { return false }
func (d *jobDir) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (d *jobDir) Remove(name string) error { return nine.ErrPerm }

// streamFile is a job output file; each open yields a reader at the
// earliest available data.
type streamFile struct {
	stream *stream
	qid    plan9.Qid
}

func (f *streamFile) Qid() plan9.Qid { return f.qid }

func (f *streamFile) Stat(name string) plan9.Dir {
	return plan9.Dir{Qid: f.qid, Mode: 0o444, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
}

func (f *streamFile) Lookup(name string) (nine.Node, error) { return nil, nine.ErrNotFound }
func (f *streamFile) Entries() ([]plan9.Dir, error)         { return nil, nil }
func (f *streamFile) Read(p []byte, off int64) (int, error) { return 0, nine.ErrPerm }
func (f *streamFile) Write(p []byte, off int64) (int, error) {
	return 0, nine.ErrPerm
}
func (f *streamFile) Writable() bool { return false }
func (f *streamFile) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (f *streamFile) Remove(name string) error { return nine.ErrPerm }

func (f *streamFile) Open(mode uint8) (nine.Node, error) {
	return &streamSession{r: f.stream.newReader(), qid: nine.NextQid(plan9.QTFILE)}, nil
}

type streamSession struct {
	r   *reader
	qid plan9.Qid
}

func (s *streamSession) Qid() plan9.Qid { return s.qid }

func (s *streamSession) Stat(name string) plan9.Dir {
	return plan9.Dir{Qid: s.qid, Mode: 0o444, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
}

func (s *streamSession) Lookup(name string) (nine.Node, error) { return nil, nine.ErrNotFound }
func (s *streamSession) Entries() ([]plan9.Dir, error)         { return nil, nil }
func (s *streamSession) Read(p []byte, off int64) (int, error) { return s.r.Read(p, off) }
func (s *streamSession) Write(p []byte, off int64) (int, error) {
	return 0, nine.ErrPerm
}
func (s *streamSession) Writable() bool { return false }
func (s *streamSession) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (s *streamSession) Remove(name string) error { return nine.ErrPerm }

// waitFile blocks until the job ends.
type waitFile struct {
	job *Job
	qid plan9.Qid
}

func (f *waitFile) Qid() plan9.Qid { return f.qid }

func (f *waitFile) Stat(name string) plan9.Dir {
	return plan9.Dir{Qid: f.qid, Mode: 0o444, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
}

func (f *waitFile) Lookup(name string) (nine.Node, error) { return nil, nine.ErrNotFound }
func (f *waitFile) Entries() ([]plan9.Dir, error)         { return nil, nil }
func (f *waitFile) Read(p []byte, off int64) (int, error) { return 0, nine.ErrPerm }
func (f *waitFile) Write(p []byte, off int64) (int, error) {
	return 0, nine.ErrPerm
}
func (f *waitFile) Writable() bool { return false }
func (f *waitFile) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (f *waitFile) Remove(name string) error { return nine.ErrPerm }

func (f *waitFile) Open(mode uint8) (nine.Node, error) {
	return &waitSession{job: f.job, qid: nine.NextQid(plan9.QTFILE)}, nil
}

type waitSession struct {
	job  *Job
	qid  plan9.Qid
	read bool
	out  []byte
}

func (s *waitSession) Qid() plan9.Qid { return s.qid }

func (s *waitSession) Stat(name string) plan9.Dir {
	return plan9.Dir{Qid: s.qid, Mode: 0o444, Name: name, Uid: "c9", Gid: "c9", Muid: "c9"}
}

func (s *waitSession) Lookup(name string) (nine.Node, error) { return nil, nine.ErrNotFound }
func (s *waitSession) Entries() ([]plan9.Dir, error)         { return nil, nil }

func (s *waitSession) Read(p []byte, off int64) (int, error) {
	if !s.read {
		status, exit := s.job.Wait()
		s.out = []byte(fmt.Sprintf("%s %d\n", status, exit))
		s.read = true
	}
	if off >= int64(len(s.out)) {
		return 0, nil
	}
	return copy(p, s.out[off:]), nil
}

func (s *waitSession) Write(p []byte, off int64) (int, error) { return 0, nine.ErrPerm }
func (s *waitSession) Writable() bool                         { return false }
func (s *waitSession) Create(name string, perm plan9.Perm) (nine.Node, error) {
	return nil, nine.ErrPerm
}
func (s *waitSession) Remove(name string) error { return nine.ErrPerm }

func copyAt(p, src []byte, off int64) int {
	if off >= int64(len(src)) {
		return 0
	}
	return copy(p, src[off:])
}
