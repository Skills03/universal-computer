# c9 — one namespace, every machine

A decentralized universal computer. Log in once and every machine you own —
or anyone shares — becomes a folder you can `cd` into.

```
$ go install github.com/Skills03/universal-computer/cmd/c9@main
$ c9 login
logged in as rishabh@desktop-5sm9v72

/ % ls
lightning/  rishabh@desktop-5sm9v72/  team/  ws/
```

Built on Plan 9 primitives — 9P2000 over TLS, per-user namespaces — in Go.

## What it is

Every operation is navigation. There are no `join`/`leave`/`online` commands:

| before | c9 |
|---|---|
| `c9 online` | `ls /` |
| `c9 join sanjeev` | `cd /sanjeev` |
| `c9 leave` | `cd ..` |
| `c9 pool` | `mkdir team` |
| `c9 join pool` | `cd team` |

The moment you are inside someone else's namespace, **you are pooling.**

## Try it — 2 minutes, 2 machines

Run `c9 login` on two machines on the same network. They see each other
in `ls /`. `cd` into the other machine, `cat specs` — that's the real
hardware, over TLS, pinned by Ed25519 identity.

For a machine reachable only over SSH — one line:

```
$ c9 ship ssh://user@host
installing c9 ... (10.9 MB)
online as /hostname
```

## Run work anywhere

```
/ % mkdir team
/ % echo 'join lightning' > team/ctl
/ % cd /ws
/ws % run cmd=python3 train.py cores=2
job 1
epoch 0: loss=29.6992 w=0.1676 b=0.0124
...
[done 0]
/ws % cat report.txt          # written on the remote machine, now in your folder
trained on linux: y = 2.0090x + 0.8613, final loss 0.2616
```

- `/ws` — your workspace. It stages to the node before a job runs and
  syncs changes back after. Files live in your namespace; machines are
  pure compute. Transfer ceases to exist.
- `/run` — the scheduler as files: write a spec, read the job id, stream
  `stdout`, block on `wait`, signal with `kill`.
- pools — signed directories: `{owner, seq, members, policy}` under an
  Ed25519 signature. Membership is the capability.
- containers — `run image=oci://python:3.12` runs the job in runc with
  cgroup quotas and your workspace bind-mounted at `/ws`.

## How it works

Three moving parts, nothing centralized:

- **agent** — one per machine; exports the machine as a 9P tree
  (`specs`, `load`, `gpu/`, `cpu/`, `mem/`, `run/`) and enforces every
  limit. The trust boundary for hardware.
- **registry** — rendezvous only. Heartbeats, addresses, signed pool
  definitions. Holds pointers, never data; kill it and established
  namespaces keep working.
- **namespace** — yours. `c9 login` composes `/` from discovery and
  relays 9P over verified TLS on walk. This tree *is* the computer.

```
/
├── rishabh@desktop/     ← your machine
├── lightning/           ← a studio in a datacenter
├── team/                ← a pool, made with mkdir
│   ├── ctl · members
│   └── run/  gpu/
└── ws/                  ← your workspace; it follows jobs
```

## Security

- Every hop is TLS 1.3 with Ed25519 certificates. Keys are pinned on
  first use; a changed key fails loudly, never silently.
- Capabilities, not logins: pool membership grants mutual use, leaving
  revokes it, owners can issue tokens. Every resource-affecting write is
  gated and audited.
- The agent enforces cgroup, GPU, and container limits on its own
  hardware no matter what a client claims.

## Links

- 90-second demo: <https://universal-computer.com/demo>
- Architecture spec (single source of truth): [ARCHITECTURE.md](ARCHITECTURE.md)
- Book a walkthrough: <https://calendly.com/rishabhkharyal4/30min>
