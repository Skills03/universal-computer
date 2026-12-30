package gateway

import (
	"testing"
	"time"
)

func TestCredentialIsSingleUseAndBound(t *testing.T) {
	credentials := testCredentials(t)
	action := testAction("task-a")
	action = issueAction(t, credentials, action)
	claims, err := credentials.VerifyAndConsume(action.Credential, action)
	if err != nil {
		t.Fatal(err)
	}
	if claims.TaskID != action.TaskID || claims.Tool != action.Tool {
		t.Fatalf("wrong claims: %+v", claims)
	}
	if _, err := credentials.VerifyAndConsume(action.Credential, action); err == nil {
		t.Fatal("credential replay succeeded")
	}
}

func TestCredentialRejectsTamperingAndWrongScope(t *testing.T) {
	credentials := testCredentials(t)
	action := issueAction(t, credentials, testAction("task-a"))
	action.Credential += "forged"
	if _, err := credentials.VerifyAndConsume(action.Credential, action); err == nil {
		t.Fatal("tampered credential accepted")
	}
	action = issueAction(t, credentials, testAction("task-a"))
	action.Resource = "other.txt"
	if _, err := credentials.VerifyAndConsume(action.Credential, action); err == nil {
		t.Fatal("credential used on another resource")
	}
}

func TestCredentialRejectsExpiredIssue(t *testing.T) {
	credentials := testCredentials(t)
	claims := Claims{
		TaskID: "task-a", TenantID: "tenant-a", AgentID: "agent-a", UserID: "user-a",
		Tool: "read", Resource: "note.txt", Nonce: "expired", Expires: time.Now().Add(-time.Second),
	}
	if _, err := credentials.Issue(claims); err == nil {
		t.Fatal("expired credential issued")
	}
}
