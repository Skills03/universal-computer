package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPCredentialExecuteAndAuditFlow(t *testing.T) {
	gateway, root := testGateway(t, []Rule{{Tool: "read", Resource: "*", Effect: Allow}})
	gateway.Register("read", WorkspaceTool{Root: root})
	action := testAction("task-a")
	action.Tool = "write"
	if _, err := (WorkspaceTool{Root: root}).Call(context.Background(), action); err != nil {
		t.Fatal(err)
	}
	action.Tool = "read"
	if _, err := (WorkspaceTool{Root: root}).Call(context.Background(), action); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewServer(gateway, "test-admin-key"))
	defer server.Close()
	claims := Claims{
		TaskID: action.TaskID, TenantID: action.TenantID, AgentID: action.AgentID,
		UserID: action.UserID, Tool: action.Tool, Resource: action.Resource,
		Nonce: "http-once", Expires: time.Now().Add(time.Minute),
	}
	var credential struct{ Credential string }
	postJSON(t, server.Client(), server.URL+"/v1/credentials", claims, &credential, "test-admin-key")
	action.Credential = credential.Credential
	var result Result
	postJSON(t, server.Client(), server.URL+"/v1/actions", action, &result, "")
	if string(result.Output) != `"ok"` {
		t.Fatalf("unexpected result: %s", result.Output)
	}
	request, err := http.NewRequest(http.MethodGet, server.URL+"/v1/audit?task=task-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-C9-Admin-Key", "test-admin-key")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var payload struct{ Events []Event }
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Events) != 1 || payload.Events[0].Effect != Allow {
		t.Fatalf("unexpected audit events: %+v", payload.Events)
	}
}

func postJSON(t *testing.T, client *http.Client, url string, input, output any, adminKey string) {
	t.Helper()
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-C9-Admin-Key", adminKey)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		t.Fatalf("POST %s returned %s", url, response.Status)
	}
	if err := json.NewDecoder(response.Body).Decode(output); err != nil {
		t.Fatal(err)
	}
}
