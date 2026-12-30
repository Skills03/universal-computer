package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditChainAndRedaction(t *testing.T) {
	root := t.TempDir()
	log, err := NewAuditLog(root)
	if err != nil {
		t.Fatal(err)
	}
	action := testAction("task-a")
	action.Input = json.RawMessage(`{"api_key":"do-not-write-this","nested":{"authorization":"also-secret"}}`)
	event, err := log.Append(action, Allow, json.RawMessage(`{"result":"ok"}`), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := log.Payload(event.InputHash)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "do-not-write-this") || strings.Contains(string(payload), "also-secret") {
		t.Fatal("secret persisted in action payload")
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(root, "events.jsonl"), filepath.Join(root, "payloads", "do-not-write-this.json")} {
		data, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "do-not-write-this") || strings.Contains(string(data), "also-secret") {
			t.Fatalf("secret persisted in %s", path)
		}
	}
	reopened, err := NewAuditLog(root)
	if err != nil {
		t.Fatal(err)
	}
	_ = reopened.Close()
}

func TestAuditRejectsTampering(t *testing.T) {
	root := t.TempDir()
	log, err := NewAuditLog(root)
	if err != nil {
		t.Fatal(err)
	}
	action := testAction("task-a")
	if _, err := log.Append(action, Allow, json.RawMessage(`{"ok":true}`), nil, 0); err != nil {
		t.Fatal(err)
	}
	_ = log.Close()
	path := filepath.Join(root, "events.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"effect":"allow"`, `"effect":"deny"`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAuditLog(root); err == nil {
		t.Fatal("tampered audit chain accepted")
	}
}
