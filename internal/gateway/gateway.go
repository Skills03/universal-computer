package gateway

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"time"
)

type Gateway struct {
	credentials *CredentialManager
	policy      *Policy
	tools       map[string]Tool
	log         *AuditLog
	now         func() time.Time
}

func New(credentials *CredentialManager, policy *Policy, log *AuditLog) *Gateway {
	return &Gateway{credentials: credentials, policy: policy, tools: make(map[string]Tool), log: log, now: time.Now}
}

func (g *Gateway) Register(name string, tool Tool) {
	g.tools[name] = tool
}

func (g *Gateway) Approve(task, tool, resource string) {
	g.policy.Approve(task, tool, resource)
}

func (g *Gateway) Execute(ctx context.Context, action Action) (Result, error) {
	if err := action.Validate(); err != nil {
		return Result{}, err
	}
	if len(action.Input) > 0 && !json.Valid(action.Input) {
		return Result{}, fmt.Errorf("%w: input is not valid JSON", ErrInvalidAction)
	}
	started := g.now()
	effect := g.policy.Authorize(action)
	if effect == Deny {
		_, auditErr := g.log.Append(action, Deny, nil, ErrDenied, g.now().Sub(started))
		if auditErr != nil {
			return Result{}, auditErr
		}
		return Result{}, ErrDenied
	}
	if effect == Approve {
		_, auditErr := g.log.Append(action, Approve, nil, ErrApprovalRequired, g.now().Sub(started))
		if auditErr != nil {
			return Result{}, auditErr
		}
		return Result{}, ErrApprovalRequired
	}
	tool, ok := g.tools[action.Tool]
	if !ok {
		_, auditErr := g.log.Append(action, Deny, nil, ErrUnknownTool, g.now().Sub(started))
		if auditErr != nil {
			return Result{}, auditErr
		}
		return Result{}, ErrUnknownTool
	}
	if _, err := g.credentials.VerifyAndConsume(action.Credential, action); err != nil {
		_, auditErr := g.log.Append(action, Deny, nil, err, g.now().Sub(started))
		if auditErr != nil {
			return Result{}, auditErr
		}
		return Result{}, err
	}
	result, err := tool.Call(ctx, action)
	latency := g.now().Sub(started)
	_, auditErr := g.log.Append(action, Allow, result.Output, err, latency)
	if auditErr != nil {
		return Result{}, auditErr
	}
	return result, err
}

func (g *Gateway) Events(taskID string) ([]Event, error) {
	return g.log.Events(taskID)
}

func (g *Gateway) Close() error {
	return g.log.Close()
}

func (g *Gateway) Replay(_ context.Context, taskID string, at int64, changes map[string]json.RawMessage) (ReplayResult, error) {
	if at < 1 || len(changes) > 1 {
		return ReplayResult{}, fmt.Errorf("replay requires one change and an action position of at least 1")
	}
	events, err := g.log.Events(taskID)
	if err != nil {
		return ReplayResult{}, err
	}
	if at > int64(len(events)) {
		return ReplayResult{}, fmt.Errorf("replay position %d exceeds task length %d", at, len(events))
	}
	for name := range changes {
		if name != "model" && name != "context_version" && name != "input" {
			return ReplayResult{}, fmt.Errorf("unsupported branch variable %q", name)
		}
	}
	branchBytes := make([]byte, 4)
	if _, err := rand.Read(branchBytes); err != nil {
		return ReplayResult{}, err
	}
	result := ReplayResult{TaskID: taskID, BranchID: fmt.Sprintf("%x", branchBytes), Fidelity: true}
	for _, event := range events {
		if event.Effect == Replayed {
			continue
		}
		input, err := g.log.Payload(event.InputHash)
		if err != nil {
			return ReplayResult{}, err
		}
		var action Action
		if err := json.Unmarshal(input, &action); err != nil {
			return ReplayResult{}, err
		}
		output := json.RawMessage("null")
		if event.OutputHash != "" {
			output, err = g.log.Payload(event.OutputHash)
			if err != nil {
				return ReplayResult{}, err
			}
		}
		if event.Sequence < at {
			result.Entries = append(result.Entries, ReplayEntry{Sequence: event.Sequence, Output: output})
			continue
		}
		changed := false
		for name, value := range changes {
			switch name {
			case "model":
				action.Model = string(value)
			case "context_version":
				action.ContextVersion = string(value)
			case "input":
				action.Input = value
			}
			changed = true
		}
		if changed {
			result.Fidelity = false
			result.ChangedActions++
		}
		result.Entries = append(result.Entries, ReplayEntry{Sequence: event.Sequence, Output: output, Mocked: true})
		replayAction := action
		replayAction.Credential = ""
		if _, err := g.log.Append(replayAction, Replayed, output, nil, 0, ReplayLink{ReplayOf: event.Hash, BranchID: result.BranchID}); err != nil {
			return ReplayResult{}, err
		}
	}
	return result, nil
}
