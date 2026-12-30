package gateway

import (
	"path"
	"strings"
	"sync"
)

type Rule struct {
	Tenant   string
	Agent    string
	Tool     string
	Resource string
	Effect   Effect
}

type Policy struct {
	rules     []Rule
	approvals map[string]bool
	mu        sync.RWMutex
}

func NewPolicy(rules []Rule) *Policy {
	return &Policy{rules: append([]Rule(nil), rules...), approvals: make(map[string]bool)}
}

func approvalKey(task, tool, resource string) string {
	return task + "\x00" + tool + "\x00" + resource
}

func (p *Policy) Approve(task, tool, resource string) {
	p.mu.Lock()
	p.approvals[approvalKey(task, tool, resource)] = true
	p.mu.Unlock()
}

func (p *Policy) Authorize(action Action) Effect {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if sensitive(action) {
		return Deny
	}
	effect := Deny
	for _, rule := range p.rules {
		if matches(rule.Tenant, action.TenantID) && matches(rule.Agent, action.AgentID) && matches(rule.Tool, action.Tool) && matches(rule.Resource, action.Resource) {
			effect = rule.Effect
		}
	}
	if effect == Approve && p.approvals[approvalKey(action.TaskID, action.Tool, action.Resource)] {
		return Allow
	}
	return effect
}

func matches(pattern, value string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	ok, _ := path.Match(pattern, value)
	return ok
}

func sensitive(action Action) bool {
	tool := strings.ToLower(action.Tool)
	resource := strings.ToLower(action.Resource)
	if tool == "export" || tool == "email" || tool == "shell" {
		for _, marker := range []string{".env", "secret", "credential", "password", "token", "private_key"} {
			if strings.Contains(resource, marker) {
				return true
			}
		}
	}
	return false
}
