# c9 — one namespace, every machine

Mount any computer as a local folder.

INSTALL:
go install github.com/Skills03/universal-computer/cmd/c9@main

USE:
c9 login
c9 mount /myserver --host YOUR_SERVER_IP
cd /myserver

That's it. Remote is now local. No scp, no rsync.

- Direct device-to-device, no relay
- Encrypted TLS 1.3
- Files never touch our server
- Fast, built on 9P2000

Share: c9 share /myserver --with friend@email.com

Demo: universal-computer.com/demo

## Agent execution gateway

`internal/gateway` adds policy-controlled agent execution, single-use task credentials, workspace confinement, an append-only audit log, and side-effect-free replay. OCI jobs use non-root users and isolated network namespaces; job deadlines use `timeout=<duration>` in the job spec.

Run the local gateway:

```bash
go run ./cmd/c9gateway
```

The server listens on `127.0.0.1:8787`. Signing and admin keys are generated under `c9-gateway-data` if `C9_GATEWAY_KEY` and `C9_ADMIN_KEY` are not supplied.

| Endpoint | Purpose |
|---|---|
| `POST /v1/credentials` | Issue a task/tool/resource-scoped credential (admin) |
| `POST /v1/actions` | Authorize and execute an action |
| `POST /v1/approvals` | Approve an action requiring human approval (admin) |
| `POST /v1/replay` | Replay or branch without repeating external actions (admin) |
| `GET /v1/audit` | Inspect hash-chained events (admin) |
| `GET /health` | Health check |

See `ARCHITECTURE.md` for controls and `reports/gateway-report.json` for measured performance, security cases, and validation limits. Reproduce the live HTTP flow with `python examples/gateway/demo.py`; see `examples/gateway/README.md`.
