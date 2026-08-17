// Package shell is the c9 session shell: a tiny rc-like REPL over the
// universal root. Everything is navigation — cd into computers, ls them,
// cat files, mkdir pools, run jobs.
package shell

import (
	"bufio"
	"fmt"
	"io"
	"path"
	"strings"

	"9fans.net/go/plan9"
	"9fans.net/go/plan9/client"
)

// Shell runs a REPL over a mounted namespace.
type Shell struct {
	Fsys *client.Fsys
	Name string
	In   io.Reader
	Out  io.Writer
	Err  io.Writer
	cwd  string
}

// New returns a shell rooted at /.
func New(fsys *client.Fsys, name string, in io.Reader, out, errw io.Writer) *Shell {
	return &Shell{Fsys: fsys, Name: name, In: in, Out: out, Err: errw, cwd: "/"}
}

// Cwd returns the current directory.
func (s *Shell) Cwd() string { return s.cwd }

func (s *Shell) printf(format string, args ...any) {
	fmt.Fprintf(s.Out, format, args...)
}

func (s *Shell) errorf(format string, args ...any) {
	fmt.Fprintf(s.Err, "c9: "+format+"\n", args...)
}

// abs resolves a possibly relative path against the cwd.
func (s *Shell) abs(p string) string {
	if strings.HasPrefix(p, "/") {
		return path.Clean(p)
	}
	return path.Clean(path.Join(s.cwd, p))
}

// Run reads commands until exit or EOF. The prompt is just the current
// path: when you are inside a machine, the path says so.
func (s *Shell) Run() error {
	sc := bufio.NewScanner(s.In)
	for {
		s.printf("%s %% ", s.cwd)
		if !sc.Scan() {
			s.printf("\n")
			return nil
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if err := s.Exec(line); err == errExit {
			return nil
		} else if err != nil {
			s.errorf("%v", err)
		}
	}
}

var errExit = fmt.Errorf("exit")

// Exec runs one command line.
func (s *Shell) Exec(line string) error {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil
	}
	cmd, args := fields[0], fields[1:]
	switch cmd {
	case "exit", "quit", "logout":
		return errExit
	case "help":
		s.printf("commands: cd ls cat echo mkdir rm run pin unpin help exit\n")
		s.printf("everything is a file; computers are folders under /\n")
		return nil
	case "cd":
		return s.cd(args)
	case "ls":
		return s.ls(args)
	case "cat":
		return s.cat(args)
	case "echo":
		return s.echo(args)
	case "mkdir":
		return s.mkdir(args)
	case "rm":
		return s.rm(args)
	case "run":
		return s.run(args)
	case "pin", "unpin":
		return s.pin(cmd, args)
	default:
		return fmt.Errorf("unknown command %q (help)", cmd)
	}
}

func (s *Shell) cd(args []string) error {
	dir := "/"
	if len(args) > 0 {
		dir = s.abs(args[0])
	}
	fid, err := s.Fsys.Open(dir, plan9.OREAD)
	if err != nil {
		return err
	}
	d, err := fid.Stat()
	fid.Close()
	if err != nil {
		return err
	}
	if d.Mode&plan9.DMDIR == 0 {
		return fmt.Errorf("%s: not a directory", dir)
	}
	s.cwd = dir
	return nil
}

func (s *Shell) ls(args []string) error {
	target := s.cwd
	if len(args) > 0 {
		target = s.abs(args[0])
	}
	fid, err := s.Fsys.Open(target, plan9.OREAD)
	if err != nil {
		return err
	}
	defer fid.Close()
	d, err := fid.Stat()
	if err != nil {
		return err
	}
	if d.Mode&plan9.DMDIR == 0 {
		s.printf("%s\n", d.Name)
		return nil
	}
	entries, err := fid.Dirreadall()
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Mode&plan9.DMDIR != 0 {
			s.printf("%s/\n", e.Name)
		} else {
			s.printf("%s\n", e.Name)
		}
	}
	return nil
}

func (s *Shell) cat(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: cat <file>")
	}
	for _, a := range args {
		fid, err := s.Fsys.Open(s.abs(a), plan9.OREAD)
		if err != nil {
			return err
		}
		buf := make([]byte, 32*1024)
		for {
			n, err := fid.Read(buf)
			if n > 0 {
				s.printf("%s", buf[:n])
			}
			if err != nil {
				break
			}
			if n == 0 {
				break
			}
		}
		fid.Close()
	}
	return nil
}

func (s *Shell) echo(args []string) error {
	// echo text > file
	text := strings.Join(args, " ")
	if i := strings.Index(text, ">"); i >= 0 {
		content := strings.TrimSpace(text[:i])
		file := strings.TrimSpace(text[i+1:])
		fid, err := s.Fsys.Open(s.abs(file), plan9.OWRITE|plan9.OTRUNC)
		if err != nil {
			return err
		}
		if _, err := fid.Write([]byte(content + "\n")); err != nil {
			fid.Close()
			return err
		}
		return fid.Close()
	}
	s.printf("%s\n", text)
	return nil
}

func (s *Shell) mkdir(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: mkdir <name>")
	}
	fid, err := s.Fsys.Create(s.abs(args[0]), plan9.OREAD, plan9.DMDIR|0o755)
	if err != nil {
		return err
	}
	return fid.Close()
}

func (s *Shell) rm(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: rm <name>")
	}
	p := s.abs(args[0])
	dir, name := path.Split(p)
	parent, err := s.Fsys.Open(dir, plan9.OREAD)
	if err != nil {
		return err
	}
	defer parent.Close()
	fid, err := parent.Walk(name)
	if err != nil {
		return err
	}
	defer fid.Close()
	return fid.Remove()
}

// run submits a job to the nearest run/new: run cmd=<command> [cores=n]
// [mem=8G] [gpu=n]. Words without '=' continue the previous value, so
// cmd=/bin/sh -c ... works.
func (s *Shell) run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: run cmd=<command> [cores=n] [mem=8G] [gpu=n]")
	}
	var fields []string
	for _, a := range args {
		if strings.Contains(a, "=") || len(fields) == 0 {
			fields = append(fields, a)
		} else {
			fields[len(fields)-1] += " " + a
		}
	}
	// running inside the workspace: the job inherits the same directory
	if s.cwd == "/ws" || strings.HasPrefix(s.cwd, "/ws/") {
		wd := strings.TrimPrefix(s.cwd, "/ws")
		wd = strings.TrimPrefix(wd, "/")
		if wd != "" {
			fields = append(fields, "wd="+wd)
		}
	}
	spec := strings.Join(fields, "\n") + "\n"
	fid, err := s.Fsys.Open(path.Join(s.cwd, "run", "new"), plan9.ORDWR)
	if err != nil {
		return err
	}
	if _, err := fid.Write([]byte(spec)); err != nil {
		fid.Close()
		return err
	}
	buf := make([]byte, 64)
	n, err := fid.Read(buf)
	fid.Close()
	if err != nil {
		return err
	}
	id := strings.TrimSpace(string(buf[:n]))
	if id == "" {
		return fmt.Errorf("no job id")
	}
	base := path.Join(s.cwd, "run", id)
	s.printf("job %s\n", id)
	// stream stdout
	out, err := s.Fsys.Open(path.Join(base, "stdout"), plan9.OREAD)
	if err != nil {
		return err
	}
	obuf := make([]byte, 32*1024)
	for {
		n, err := out.Read(obuf)
		if n > 0 {
			s.printf("%s", obuf[:n])
		}
		if err != nil {
			break
		}
		if n == 0 {
			break
		}
	}
	out.Close()
	// wait for the terminal state
	wait, err := s.Fsys.Open(path.Join(base, "wait"), plan9.OREAD)
	if err != nil {
		return err
	}
	n, err = wait.Read(buf)
	wait.Close()
	if err != nil {
		return err
	}
	s.printf("[%s]\n", strings.TrimSpace(string(buf[:n])))
	return nil
}

func (s *Shell) pin(cmd string, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: %s <node>", cmd)
	}
	val := "yes"
	if cmd == "unpin" {
		val = "no"
	}
	fid, err := s.Fsys.Open(path.Join(s.abs(args[0]), "pin"), plan9.OWRITE|plan9.OTRUNC)
	if err != nil {
		return err
	}
	if _, err := fid.Write([]byte(val + "\n")); err != nil {
		fid.Close()
		return err
	}
	return fid.Close()
}
