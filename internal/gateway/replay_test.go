package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
)

type sequenceTool struct{ calls int }

func (s *sequenceTool) Call(_ context.Context, _ Action) (Result, error) {
	s.calls++
	return Result{Output: json.RawMessage(fmt.Sprintf(`{"call":%d}`, s.calls))}, nil
}

func TestReplayIsExactAndDoesNotRepeatExternalActions(t *testing.T) {
	gateway, _ := testGateway(t, []Rule{{Tool: "read", Resource: "*", Effect: Allow}})
	tool := &sequenceTool{}
	gateway.Register("read", tool)
	for _, resource := range []string{"task-a/one.txt", "task-a/two.txt"} {
		action := testAction("task-a")
		action.Resource = resource
		action = issueAction(t, gateway.credentials, action)
		if _, err := gateway.Execute(context.Background(), action); err != nil {
			t.Fatal(err)
		}
	}
	result, err := gateway.Replay(context.Background(), "task-a", 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Fidelity || result.ChangedActions != 0 {
		t.Fatalf("unchanged fork was not exact: %+v", result)
	}
	if result.ExternalCalls != 0 || tool.calls != 2 {
		t.Fatalf("replay repeated external actions: %+v tool calls=%d", result, tool.calls)
	}
	if len(result.Entries) != 2 || !result.Entries[1].Mocked {
		t.Fatalf("unexpected replay entries: %+v", result.Entries)
	}
	var payload map[string]int
	if err := json.Unmarshal(result.Entries[1].Output, &payload); err != nil || payload["call"] != 2 {
		t.Fatalf("wrong replayed output: %s %v", result.Entries[1].Output, err)
	}
	events, err := gateway.Events("task-a")
	if err != nil {
		t.Fatal(err)
	}
	last := events[len(events)-1]
	if last.Effect != Replayed || last.BranchID != result.BranchID || last.ReplayOf == "" {
		t.Fatalf("missing replay provenance: %+v", last)
	}
}

func TestReplayBranchMarksChangedInputAndKeepsToolsMocked(t *testing.T) {
	gateway, _ := testGateway(t, []Rule{{Tool: "read", Resource: "*", Effect: Allow}})
	tool := &sequenceTool{}
	gateway.Register("read", tool)
	action := testAction("task-a")
	action = issueAction(t, gateway.credentials, action)
	if _, err := gateway.Execute(context.Background(), action); err != nil {
		t.Fatal(err)
	}
	changes := map[string]json.RawMessage{"input": json.RawMessage(`{"content":"changed"}`)}
	result, err := gateway.Replay(context.Background(), "task-a", 1, changes)
	if err != nil {
		t.Fatal(err)
	}
	if result.Fidelity || result.ChangedActions != 1 || result.ExternalCalls != 0 || tool.calls != 1 {
		t.Fatalf("unexpected branch result: %+v calls=%d", result, tool.calls)
	}
}
