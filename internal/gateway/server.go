package gateway

import (
	"encoding/json"
	"errors"
	"net/http"
)

type Server struct {
	gateway  *Gateway
	adminKey string
}

func NewServer(gateway *Gateway, adminKey string) *Server {
	return &Server{gateway: gateway, adminKey: adminKey}
}

func (s *Server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", "application/json")
	switch request.URL.Path {
	case "/health":
		if request.Method != http.MethodGet {
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writeJSON(writer, http.StatusOK, map[string]any{"status": "ok"})
	case "/v1/credentials":
		if !s.authorized(request) {
			writeJSON(writer, http.StatusForbidden, map[string]string{"error": ErrDenied.Error()})
			return
		}
		if request.Method != http.MethodPost {
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var claims Claims
		if err := json.NewDecoder(request.Body).Decode(&claims); err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		token, err := s.gateway.credentials.Issue(claims)
		if err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"credential": token})
	case "/v1/approvals":
		if !s.authorized(request) {
			writeJSON(writer, http.StatusForbidden, map[string]string{"error": ErrDenied.Error()})
			return
		}
		if request.Method != http.MethodPost {
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var approval struct{ TaskID, Tool, Resource string }
		if err := json.NewDecoder(request.Body).Decode(&approval); err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.gateway.Approve(approval.TaskID, approval.Tool, approval.Resource)
		writeJSON(writer, http.StatusOK, map[string]bool{"approved": true})
	case "/v1/actions":
		if request.Method != http.MethodPost {
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var action Action
		if err := json.NewDecoder(request.Body).Decode(&action); err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		result, err := s.gateway.Execute(request.Context(), action)
		if err != nil {
			status := http.StatusForbidden
			if errors.Is(err, ErrApprovalRequired) {
				status = http.StatusConflict
			} else if errors.Is(err, ErrUnknownTool) {
				status = http.StatusNotFound
			} else if errors.Is(err, ErrInvalidAction) {
				status = http.StatusBadRequest
			}
			writeJSON(writer, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(writer, http.StatusOK, result)
	case "/v1/replay":
		if !s.authorized(request) {
			writeJSON(writer, http.StatusForbidden, map[string]string{"error": ErrDenied.Error()})
			return
		}
		if request.Method != http.MethodPost {
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var replay struct {
			TaskID  string                     `json:"task_id"`
			At      int64                      `json:"at"`
			Changes map[string]json.RawMessage `json:"changes"`
		}
		if err := json.NewDecoder(request.Body).Decode(&replay); err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		result, err := s.gateway.Replay(request.Context(), replay.TaskID, replay.At, replay.Changes)
		if err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(writer, http.StatusOK, result)
	case "/v1/audit":
		if !s.authorized(request) {
			writeJSON(writer, http.StatusForbidden, map[string]string{"error": ErrDenied.Error()})
			return
		}
		if request.Method != http.MethodGet {
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		events, err := s.gateway.Events(request.URL.Query().Get("task"))
		if err != nil {
			writeJSON(writer, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(writer, http.StatusOK, map[string]any{"events": events})
	default:
		writeJSON(writer, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func (s *Server) authorized(request *http.Request) bool {
	return s.adminKey != "" && request.Header.Get("X-C9-Admin-Key") == s.adminKey
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}
