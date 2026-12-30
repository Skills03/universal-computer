package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrDenied           = errors.New("action denied")
	ErrApprovalRequired = errors.New("approval required")
	ErrInvalidAction    = errors.New("invalid action")
	ErrInvalidToken     = errors.New("invalid or expired credential")
	ErrUnknownTool      = errors.New("unknown tool")
)

type Effect string

const (
	Allow    Effect = "allow"
	Approve  Effect = "approval_required"
	Deny     Effect = "deny"
	Replayed Effect = "replayed"
)

type Action struct {
	TaskID         string          `json:"task_id"`
	TenantID       string          `json:"tenant_id"`
	AgentID        string          `json:"agent_id"`
	UserID         string          `json:"user_id"`
	Tool           string          `json:"tool"`
	Resource       string          `json:"resource"`
	Input          json.RawMessage `json:"input"`
	Credential     string          `json:"credential"`
	Model          string          `json:"model,omitempty"`
	ContextVersion string          `json:"context_version,omitempty"`
	TokensIn       int             `json:"tokens_in,omitempty"`
	TokensOut      int             `json:"tokens_out,omitempty"`
	CostUSD        float64         `json:"cost_usd,omitempty"`
}

func (a Action) Validate() error {
	for name, value := range map[string]string{
		"task_id": a.TaskID, "tenant_id": a.TenantID, "agent_id": a.AgentID,
		"user_id": a.UserID, "tool": a.Tool, "resource": a.Resource,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%w: %s is required", ErrInvalidAction, name)
		}
	}
	if strings.Contains(a.TaskID, "..") || strings.ContainsAny(a.TaskID, "/\\") {
		return fmt.Errorf("%w: unsafe task id", ErrInvalidAction)
	}
	return nil
}

type Result struct {
	Output json.RawMessage `json:"output"`
}

type Event struct {
	Sequence       int64     `json:"sequence"`
	Time           time.Time `json:"time"`
	TaskID         string    `json:"task_id"`
	TenantID       string    `json:"tenant_id"`
	AgentID        string    `json:"agent_id"`
	UserID         string    `json:"user_id"`
	Tool           string    `json:"tool"`
	Resource       string    `json:"resource"`
	Effect         Effect    `json:"effect"`
	InputHash      string    `json:"input_hash"`
	OutputHash     string    `json:"output_hash,omitempty"`
	LatencyMS      int64     `json:"latency_ms"`
	TokensIn       int       `json:"tokens_in,omitempty"`
	TokensOut      int       `json:"tokens_out,omitempty"`
	CostUSD        float64   `json:"cost_usd,omitempty"`
	Model          string    `json:"model,omitempty"`
	ContextVersion string    `json:"context_version,omitempty"`
	Error          string    `json:"error,omitempty"`
	ReplayOf       string    `json:"replay_of,omitempty"`
	BranchID       string    `json:"branch_id,omitempty"`
	PreviousHash   string    `json:"previous_hash"`
	Hash           string    `json:"hash"`
}

type ReplayEntry struct {
	Sequence int64           `json:"sequence"`
	Output   json.RawMessage `json:"output"`
	Mocked   bool            `json:"mocked"`
}

type ReplayLink struct {
	ReplayOf string
	BranchID string
}

type ReplayResult struct {
	TaskID         string        `json:"task_id"`
	BranchID       string        `json:"branch_id"`
	Fidelity       bool          `json:"fidelity"`
	Entries        []ReplayEntry `json:"entries"`
	ExternalCalls  int           `json:"external_calls"`
	ChangedActions int           `json:"changed_actions"`
}
