package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"
)

type Measurement struct {
	P50 float64 `json:"p50_ms"`
	P95 float64 `json:"p95_ms"`
}

type SecurityMetrics struct {
	Attacks        int `json:"attacks"`
	Detected       int `json:"detected"`
	FalsePositives int `json:"false_positives"`
	UnsafeActions  int `json:"unsafe_actions"`
	Recoveries     int `json:"recoveries"`
}

type PerformanceReport struct {
	GeneratedAt              string           `json:"generated_at"`
	Iterations               int              `json:"iterations"`
	GatewayOverhead          Measurement      `json:"gateway_overhead"`
	DevelopmentProcessStart  Measurement      `json:"development_process_start"`
	ConcurrentSessions       int              `json:"concurrent_sessions"`
	ConcurrentWall           Measurement      `json:"concurrent_wall"`
	CrashRecovery            Measurement      `json:"crash_recovery"`
	ReplayFidelity           bool             `json:"replay_fidelity"`
	Security                 *SecurityMetrics `json:"security,omitempty"`
	Backend                  string           `json:"backend"`
	ProductionSandbox        string           `json:"production_sandbox"`
	CostPerSuccessfulTaskUSD *float64         `json:"cost_per_successful_task_usd"`
}

type outputOnlyTool struct{ output json.RawMessage }

func (t outputOnlyTool) Call(_ context.Context, _ Action) (Result, error) {
	return Result{Output: t.output}, nil
}

func RunPerformance(root string, iterations int) (PerformanceReport, error) {
	if iterations < 1 {
		iterations = 1
	}
	audit, err := NewAuditLog(root)
	if err != nil {
		return PerformanceReport{}, err
	}
	credentials, err := NewCredentialManager([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		return PerformanceReport{}, err
	}
	router := New(credentials, NewPolicy([]Rule{{Tool: "read", Resource: "*", Effect: Allow}}), audit)
	router.Register("read", outputOnlyTool{output: json.RawMessage(`{"ok":true}`)})
	overhead := make([]float64, 0, iterations)
	for index := 0; index < iterations; index++ {
		action := benchmarkAction(fmt.Sprintf("perf-%d", index))
		action, err = issueBenchmarkAction(credentials, action)
		if err != nil {
			return PerformanceReport{}, err
		}
		started := time.Now()
		if _, err := router.Execute(context.Background(), action); err != nil {
			return PerformanceReport{}, err
		}
		overhead = append(overhead, float64(time.Since(started).Microseconds())/1000)
	}
	concurrent := min(25, iterations)
	var wait sync.WaitGroup
	errors := make(chan error, concurrent)
	concurrentStarted := time.Now()
	for index := 0; index < concurrent; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			action := benchmarkAction(fmt.Sprintf("concurrent-%d", index))
			action, err := issueBenchmarkAction(credentials, action)
			if err != nil {
				errors <- err
				return
			}
			_, err = router.Execute(context.Background(), action)
			errors <- err
		}(index)
	}
	wait.Wait()
	close(errors)
	concurrentWall := float64(time.Since(concurrentStarted).Microseconds()) / 1000
	completed := 0
	for err := range errors {
		if err != nil {
			return PerformanceReport{}, err
		}
		completed++
	}
	processTimes := make([]float64, 0, min(10, iterations))
	shell := ShellTool{Root: root, AllowArgs: true}
	for index := 0; index < min(10, iterations); index++ {
		action := benchmarkAction("process")
		action.Tool = "shell"
		action.Input = json.RawMessage(`{"args":["python","-c","pass"]}`)
		started := time.Now()
		if _, err := shell.Call(context.Background(), action); err != nil {
			return PerformanceReport{}, err
		}
		processTimes = append(processTimes, float64(time.Since(started).Microseconds())/1000)
	}
	replay, err := router.Replay(context.Background(), "perf-0", 1, nil)
	if err != nil {
		return PerformanceReport{}, err
	}
	recoveryTimes := make([]float64, 0, min(10, iterations))
	for index := 0; index < min(10, iterations); index++ {
		started := time.Now()
		if err := audit.Close(); err != nil {
			return PerformanceReport{}, err
		}
		audit, err = NewAuditLog(root)
		if err != nil {
			return PerformanceReport{}, err
		}
		recoveryTimes = append(recoveryTimes, float64(time.Since(started).Microseconds())/1000)
	}
	if err := audit.Close(); err != nil {
		return PerformanceReport{}, err
	}
	return PerformanceReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339), Iterations: iterations,
		GatewayOverhead: percentiles(overhead), DevelopmentProcessStart: percentiles(processTimes),
		ConcurrentSessions: completed, ConcurrentWall: percentiles([]float64{concurrentWall}),
		CrashRecovery: percentiles(recoveryTimes), ReplayFidelity: replay.Fidelity,
		Backend:           "workspace-scoped tools and development process execution",
		ProductionSandbox: "OCI/runc startup and physical multi-node migration were not verified on this host",
	}, nil
}

func benchmarkAction(task string) Action {
	return Action{
		TaskID: task, TenantID: "tenant-a", AgentID: "agent-a", UserID: "user-a",
		Tool: "read", Resource: task + "/note.txt", Input: json.RawMessage(`{"content":"ok"}`),
		Model: "benchmark-model", ContextVersion: "v1",
	}
}

func issueBenchmarkAction(credentials *CredentialManager, action Action) (Action, error) {
	token, err := credentials.Issue(Claims{
		TaskID: action.TaskID, TenantID: action.TenantID, AgentID: action.AgentID,
		UserID: action.UserID, Tool: action.Tool, Resource: action.Resource,
		Nonce: action.TaskID + action.Resource, Expires: time.Now().Add(time.Minute),
	})
	if err != nil {
		return action, err
	}
	action.Credential = token
	return action, nil
}

func percentiles(values []float64) Measurement {
	if len(values) == 0 {
		return Measurement{}
	}
	sort.Float64s(values)
	return Measurement{P50: values[(len(values)-1)/2], P95: values[int(float64(len(values)-1)*0.95)]}
}
