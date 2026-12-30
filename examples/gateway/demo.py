import json
import os
import subprocess
import tempfile
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = "http://127.0.0.1:8787"
ADMIN = "gateway-demo-admin-key-0123456789"


def call(path, payload=None, admin=False):
    headers = {"Content-Type": "application/json"}
    if admin:
        headers["X-C9-Admin-Key"] = ADMIN
    request = urllib.request.Request(
        BASE + path,
        data=None if payload is None else json.dumps(payload).encode(),
        headers=headers,
        method="POST" if payload is not None else "GET",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


def main():
    with tempfile.TemporaryDirectory(prefix="c9-gateway-demo-") as data:
        environment = dict(os.environ)
        environment["C9_GATEWAY_KEY"] = "0123456789abcdef0123456789abcdef"
        environment["C9_ADMIN_KEY"] = ADMIN
        binary = Path(data) / "c9gateway.exe"
        subprocess.run(["go", "build", "-o", str(binary), "./cmd/c9gateway"], cwd=ROOT, check=True)
        process = subprocess.Popen(
            [str(binary), "-addr", "127.0.0.1:8787", "-data", data],
            cwd=ROOT,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError(process.stdout.read())
                try:
                    call("/health")
                    break
                except Exception:
                    time.sleep(0.1)
            else:
                raise RuntimeError("gateway did not become ready")
            expiry = (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat().replace("+00:00", "Z")

            def claims(tool):
                return {
                    "task_id": "demo-task",
                    "tenant_id": "demo-tenant",
                    "agent_id": "demo-agent",
                    "user_id": "demo-user",
                    "tool": tool,
                    "resource": "demo-task/note.txt",
                    "nonce": tool + "-once",
                    "expires": expiry,
                }

            write_token = call("/v1/credentials", claims("write"), True)["credential"]
            action = {
                "task_id": "demo-task",
                "tenant_id": "demo-tenant",
                "agent_id": "demo-agent",
                "user_id": "demo-user",
                "tool": "write",
                "resource": "demo-task/note.txt",
                "input": {"content": "hello from public reproduction"},
                "credential": write_token,
                "model": "reproduction",
                "context_version": "v1",
            }
            written = call("/v1/actions", action)
            read_token = call("/v1/credentials", claims("read"), True)["credential"]
            action.update(tool="read", credential=read_token, input={})
            read = call("/v1/actions", action)
            replay = call("/v1/replay", {"task_id": "demo-task", "at": 1, "changes": {}}, True)
            audit = call("/v1/audit?task=demo-task", admin=True)
            result = {
                "write": written,
                "read": read,
                "replay_fidelity": replay["fidelity"],
                "external_calls": replay["external_calls"],
                "audit_events": len(audit["events"]),
            }
            if result != {
                "write": {"output": "written"},
                "read": {"output": "hello from public reproduction"},
                "replay_fidelity": True,
                "external_calls": 0,
                "audit_events": 4,
            }:
                raise RuntimeError(f"unexpected reproduction result: {result}")
            print(json.dumps(result, indent=2))
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()


if __name__ == "__main__":
    main()
