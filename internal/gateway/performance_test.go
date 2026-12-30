package gateway

import "testing"

func TestPerformanceReportMeasuresRealExecution(t *testing.T) {
	report, err := RunPerformance(t.TempDir(), 3)
	if err != nil {
		t.Fatal(err)
	}
	if report.Iterations != 3 || report.ConcurrentSessions != 3 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if !report.ReplayFidelity {
		t.Fatal("replay fidelity was not verified")
	}
	if report.GatewayOverhead.P95 <= 0 || report.DevelopmentProcessStart.P95 <= 0 || report.CrashRecovery.P95 <= 0 {
		t.Fatalf("missing real timing measurements: %+v", report)
	}
	if report.CostPerSuccessfulTaskUSD != nil {
		t.Fatal("production dollar cost was invented")
	}
}
