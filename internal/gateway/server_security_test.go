package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuditAndReplayRequireAdminKey(t *testing.T) {
	gateway, _ := testGateway(t, nil)
	server := httptest.NewServer(NewServer(gateway, "test-admin-key"))
	defer server.Close()
	for _, path := range []string{"/v1/audit?task=task-a", "/v1/replay"} {
		request, err := http.NewRequest(http.MethodPost, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("%s allowed without admin key: %s", path, response.Status)
		}
	}
}
