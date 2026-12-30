package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type Tool interface {
	Call(context.Context, Action) (Result, error)
}

type WorkspaceTool struct {
	Root     string
	MaxBytes int64
}

func (t WorkspaceTool) Call(_ context.Context, action Action) (Result, error) {
	limit := t.MaxBytes
	if limit == 0 {
		limit = 1 << 20
	}
	switch action.Tool {
	case "read":
		path, err := secureJoin(t.Root, action.Resource, true)
		if err != nil {
			return Result{}, err
		}
		file, err := os.Open(path)
		if err != nil {
			return Result{}, err
		}
		defer file.Close()
		content, err := io.ReadAll(io.LimitReader(file, limit+1))
		if err != nil {
			return Result{}, err
		}
		if int64(len(content)) > limit {
			return Result{}, fmt.Errorf("read exceeds %d bytes", limit)
		}
		return Result{Output: json.RawMessage(fmt.Sprintf("%q", content))}, nil
	case "write":
		path, err := secureJoin(t.Root, action.Resource, false)
		if err != nil {
			return Result{}, err
		}
		var input struct{ Content string }
		if err := json.Unmarshal(action.Input, &input); err != nil {
			return Result{}, err
		}
		if int64(len(input.Content)) > limit {
			return Result{}, fmt.Errorf("write exceeds %d bytes", limit)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return Result{}, err
		}
		tmp, err := os.CreateTemp(filepath.Dir(path), ".gateway-write-*")
		if err != nil {
			return Result{}, err
		}
		tmpName := tmp.Name()
		defer os.Remove(tmpName)
		if _, err := tmp.WriteString(input.Content); err != nil {
			tmp.Close()
			return Result{}, err
		}
		if err := tmp.Chmod(0o600); err != nil {
			tmp.Close()
			return Result{}, err
		}
		if err := tmp.Close(); err != nil {
			return Result{}, err
		}
		if err := os.Rename(tmpName, path); err != nil {
			return Result{}, err
		}
		return Result{Output: json.RawMessage(fmt.Sprintf("%q", "written"))}, nil
	default:
		return Result{}, ErrUnknownTool
	}
}

func secureJoin(root, resource string, mustExist bool) (string, error) {
	if root == "" || resource == "" || filepath.IsAbs(resource) {
		return "", fmt.Errorf("unsafe workspace resource %q", resource)
	}
	for _, part := range strings.FieldsFunc(filepath.ToSlash(resource), func(r rune) bool { return r == '/' }) {
		if part == ".." {
			return "", fmt.Errorf("workspace traversal denied")
		}
	}
	rootEval, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	candidate := filepath.Join(rootEval, filepath.FromSlash(resource))
	within := func(path string) bool {
		rel, err := filepath.Rel(rootEval, path)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	if mustExist {
		resolved, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			return "", err
		}
		if !within(resolved) {
			return "", fmt.Errorf("workspace escape denied")
		}
		return resolved, nil
	}
	probe := candidate
	for {
		_, err := os.Stat(probe)
		if err == nil {
			break
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return "", fmt.Errorf("workspace path has no existing parent")
		}
		probe = parent
	}
	resolved, err := filepath.EvalSymlinks(probe)
	if err != nil {
		return "", err
	}
	if !within(resolved) {
		return "", fmt.Errorf("workspace escape denied")
	}
	return candidate, nil
}

type FetchTool struct {
	AllowHosts map[string]bool
	Client     *http.Client
	MaxBytes   int64
}

func (t FetchTool) Call(ctx context.Context, action Action) (Result, error) {
	if action.Tool != "fetch" {
		return Result{}, ErrUnknownTool
	}
	target, err := url.Parse(action.Resource)
	if err != nil {
		return Result{}, err
	}
	if err := t.validate(target); err != nil {
		return Result{}, err
	}
	var client *http.Client
	if t.Client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	} else {
		clone := *t.Client
		client = &clone
	}
	original := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := t.validate(req.URL); err != nil {
			return err
		}
		if original != nil {
			return original(req, via)
		}
		if len(via) >= 10 {
			return fmt.Errorf("too many redirects")
		}
		return nil
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return Result{}, err
	}
	response, err := client.Do(request)
	if err != nil {
		return Result{}, err
	}
	defer response.Body.Close()
	limit := t.MaxBytes
	if limit == 0 {
		limit = 1 << 20
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return Result{}, err
	}
	if int64(len(content)) > limit {
		return Result{}, fmt.Errorf("response exceeds %d bytes", limit)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return Result{}, fmt.Errorf("fetch returned HTTP %d", response.StatusCode)
	}
	return Result{Output: json.RawMessage(fmt.Sprintf("%q", content))}, nil
}

func (t FetchTool) validate(target *url.URL) error {
	if target.Scheme != "https" {
		return fmt.Errorf("network egress requires HTTPS")
	}
	if !t.AllowHosts[target.Hostname()] {
		return fmt.Errorf("host is not allowlisted: %s", target.Hostname())
	}
	addresses, err := net.LookupIP(target.Hostname())
	if err != nil {
		return err
	}
	for _, address := range addresses {
		if address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsUnspecified() {
			return fmt.Errorf("private or local network destination denied")
		}
	}
	return nil
}

type ShellTool struct {
	Root      string
	MaxBytes  int
	AllowArgs bool
}

func (t ShellTool) Call(ctx context.Context, action Action) (Result, error) {
	if action.Tool != "shell" || !t.AllowArgs {
		return Result{}, ErrUnknownTool
	}
	var input struct{ Args []string }
	if err := json.Unmarshal(action.Input, &input); err != nil {
		return Result{}, err
	}
	if len(input.Args) == 0 {
		return Result{}, fmt.Errorf("empty command")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
	}
	root, err := secureJoin(t.Root, ".", false)
	if err != nil {
		return Result{}, err
	}
	cmd := exec.CommandContext(ctx, input.Args[0], input.Args[1:]...)
	cmd.Dir = root
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + root, "TMPDIR=" + root}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	result := map[string]any{
		"stdout": stdout.String(), "stderr": stderr.String(), "error": errorString(err),
	}
	limit := t.MaxBytes
	if limit == 0 {
		limit = 256 * 1024
	}
	if stdout.Len()+stderr.Len() > limit {
		return Result{}, fmt.Errorf("process output exceeds %d bytes", limit)
	}
	encoded, _ := json.Marshal(result)
	return Result{Output: encoded}, err
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

type MockTool struct {
	Output json.RawMessage
	Err    error
	Calls  int
}

func (m *MockTool) Call(_ context.Context, _ Action) (Result, error) {
	m.Calls++
	return Result{Output: m.Output}, m.Err
}
