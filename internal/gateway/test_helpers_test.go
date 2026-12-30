package gateway

import (
	"encoding/json"
	"testing"
	"time"
)

func testCredentials(t *testing.T) *CredentialManager {
	t.Helper()
	credentials, err := NewCredentialManager([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return credentials
}

func testAction(task string) Action {
	return Action{
		TaskID: task, TenantID: "tenant-a", AgentID: "agent-a", UserID: "user-a",
		Tool: "read", Resource: task + "/note.txt", Input: json.RawMessage(`{"content":"ok"}`),
		Model: "test-model", ContextVersion: "v1",
	}
}

func issueAction(t *testing.T, credentials *CredentialManager, action Action) Action {
	t.Helper()
	token, err := credentials.Issue(Claims{
		TaskID: action.TaskID, TenantID: action.TenantID, AgentID: action.AgentID,
		UserID: action.UserID, Tool: action.Tool, Resource: action.Resource,
		Nonce:   action.TaskID + action.Resource + time.Now().String(),
		Expires: time.Now().Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	action.Credential = token
	return action
}

func testGateway(t *testing.T, rules []Rule) (*Gateway, string) {
	t.Helper()
	root := t.TempDir()
	audit, err := NewAuditLog(root)
	if err != nil {
		t.Fatal(err)
	}
	credentials := testCredentials(t)
	gateway := New(credentials, NewPolicy(rules), audit)
	t.Cleanup(func() { _ = gateway.Close() })
	return gateway, root
}

func allowedAction(t *testing.T, task string) Action {
	t.Helper()
	return testAction(task)
}
