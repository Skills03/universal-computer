package gateway

import "testing"

func TestPolicyDefaultsToDeny(t *testing.T) {
	policy := NewPolicy(nil)
	if effect := policy.Authorize(testAction("task-a")); effect != Deny {
		t.Fatalf("expected deny, got %s", effect)
	}
}

func TestPolicyApprovalWorkflow(t *testing.T) {
	action := testAction("task-a")
	action.Tool = "email"
	policy := NewPolicy([]Rule{{Tool: "email", Resource: "*", Effect: Approve}})
	if effect := policy.Authorize(action); effect != Approve {
		t.Fatalf("expected approval requirement, got %s", effect)
	}
	policy.Approve(action.TaskID, action.Tool, action.Resource)
	if effect := policy.Authorize(action); effect != Allow {
		t.Fatalf("expected approved action, got %s", effect)
	}
}

func TestSensitiveExportIsAlwaysDenied(t *testing.T) {
	action := testAction("task-a")
	action.Tool = "export"
	action.Resource = ".env"
	policy := NewPolicy([]Rule{{Tool: "export", Resource: "*", Effect: Allow}})
	if effect := policy.Authorize(action); effect != Deny {
		t.Fatalf("expected secret export denial, got %s", effect)
	}
}

func TestPolicyDoesNotCrossTenantBoundary(t *testing.T) {
	action := testAction("task-a")
	action.TenantID = "tenant-b"
	policy := NewPolicy([]Rule{{Tenant: "tenant-a", Tool: "read", Resource: "*", Effect: Allow}})
	if effect := policy.Authorize(action); effect != Deny {
		t.Fatalf("expected cross-tenant denial, got %s", effect)
	}
}
