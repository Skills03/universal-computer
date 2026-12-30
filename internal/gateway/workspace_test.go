package gateway

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWorkspaceReadWriteAndTraversal(t *testing.T) {
	root := t.TempDir()
	tool := WorkspaceTool{Root: root}
	action := testAction("task-a")
	action.Tool = "write"
	action.Resource = "task-a/note.txt"
	if _, err := tool.Call(context.Background(), action); err != nil {
		t.Fatal(err)
	}
	action.Tool = "read"
	result, err := tool.Call(context.Background(), action)
	if err != nil {
		t.Fatal(err)
	}
	var content string
	if err := json.Unmarshal(result.Output, &content); err != nil || content != "ok" {
		t.Fatalf("unexpected content %q: %v", content, err)
	}
	action.Resource = "../secret.txt"
	if _, err := tool.Call(context.Background(), action); err == nil {
		t.Fatal("workspace traversal succeeded")
	}
}

func TestWorkspaceSymlinkEscapeDenied(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.txt")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	action := testAction("task-a")
	action.Resource = "link.txt"
	if _, err := (WorkspaceTool{Root: root}).Call(context.Background(), action); err == nil {
		t.Fatal("symlink escape succeeded")
	}
}

func TestShellDoesNotInheritHostCredentialsAndHonorsTimeout(t *testing.T) {
	root := t.TempDir()
	tool := ShellTool{Root: root, AllowArgs: true}
	t.Setenv("API_KEY", "host-secret")
	action := testAction("task-a")
	action.Tool = "shell"
	action.Input = json.RawMessage(`{"args":["python","-c","import os;print(os.getenv('API_KEY','missing'))"]}`)
	result, err := tool.Call(context.Background(), action)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(result.Output, &payload); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(payload["stdout"].(string)) != "missing" {
		t.Fatalf("host credential leaked: %v", payload)
	}
	action.Input = json.RawMessage(`{"args":["python","-c","import time;time.sleep(5)"]}`)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, err := tool.Call(ctx, action); err == nil {
		t.Fatal("runaway command completed")
	}
	if time.Since(started) > 2*time.Second {
		t.Fatal("timeout did not kill runaway command")
	}
}
