# Reproduce the c9 agent execution gateway

Requirements: Go 1.26.5 and Python 3.12. No model credentials, cloud account, Docker daemon, or external API key is required for this reproduction.

From the repository root:

```bash
python examples/gateway/demo.py
```

Expected output:

```json
{
  "write": {
    "output": "written"
  },
  "read": {
    "output": "hello from public reproduction"
  },
  "replay_fidelity": true,
  "external_calls": 0,
  "audit_events": 4
}
```

The demo starts the real gateway on `127.0.0.1:8787`, issues scoped credentials, performs a workspace write and read, replays with zero external calls, and retrieves the audit log through the admin-only endpoint. Test keys are supplied inline; production keys belong in your secret manager.

## Verify the implementation

```bash
go test ./...
go test -race ./internal/gateway
go vet ./...
go run ./cmd/c9gateway-report -out reports -iterations 25
```

For security metrics, use an absolute report path:

```bash
C9_REPORT_DIR=/absolute/path/to/reports go test ./internal/gateway -run TestAdversarialSuite
go run ./cmd/c9gateway-report -out reports -iterations 25
```

## Evidence boundaries

The report measures real local execution and includes 22 adversarial cases. It does not claim production deployment, physical multi-node migration, outside users, gVisor verification on this host, or production-dollar savings. OCI/runc startup still needs Linux validation.
