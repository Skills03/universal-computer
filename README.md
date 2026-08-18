# c9 — a decentralized universal computer

Every folder is a computer. `cd` into a folder is the same as `cd` into a
computer; the root is the universal computer. Built on Plan 9 primitives —
9P over TLS, per-user namespaces — in Go.

```
c9 login            # one command: agent, registry, namespace, shell

/                   # the root: contains all computers
/rishabh            # a computer (yours)
/sanjeev            # a computer, appears when it comes online

cd /sanjeev         # the moment you are inside someone else's
                    # namespace, you are pooling
mkdir pool          # create a pool
cd pool             # join it
```

No `join`/`leave`/`online` commands: presence is `ls`, join is `cd`, leave is
`cd ..`, pools are `mkdir`. Everything is a file — `/cpu/ctl` is a quota,
`/gpu/0/ctl` allocates a GPU on open, `/run` is the scheduler.

## Run a job

```
{ echo 'cmd=python3 train.py'; cat } <> team/run/new
cat team/run/3/stdout   # streams back from wherever it ran
cat team/run/3/wait     # [done 0]
```

Your `/ws` workspace stages to the node before a job runs and syncs back
after — files live in your namespace, machines are pure compute. No
transfer step.

## Build and run

```
go build -o c9 ./cmd/c9
./c9 login
```

Requirements: Go 1.21+, and on Windows/macOS you get the built-in shell;
on Linux the same tree can also be mounted at `/` with FUSE
(`c9 login -fuse /mnt/n9`). Linux nodes can run jobs in containers:
`./c9 login -runtime runc` (needs `runc` and, for images, `skopeo`).

## Bring a machine online

```
c9 ship ssh://user@host          # installs, starts, holds the tunnels
c9 ship list
c9 ship down <folder>            # cleanly takes it offline
```

Whatever makes `ssh user@host` work makes `c9 ship` work (agent, keys,
known_hosts). The linux binary is cached, so ships after the first are
instant and don't need Go.

## Security model

- **Transport**: 9P over TLS 1.3 everywhere; Ed25519 identities.
- **Trust**: TOFU key pinning — first use auto-trusts, a changed key always
  fails. `echo no > /sanjeev/pin` revokes and it sticks.
- **Capabilities**: pool membership is the capability. Joining a pool grants
  every member access to your machine; leaving revokes it. Owners can grant
  tokens instead: `echo 'token friend@box' > ctl`.
- **Workspace**: `/ws` is private to your identity.
- **Isolation**: Linux jobs run in runc containers with cgroup quotas.

## Status

Working prototype. Race-clean test suite; exercised for real against a
lightning.ai studio (trained a model in a runc container on the remote,
results synced back to the local workspace). Known gaps: FUSE writes are
untested, the registry holds pools in memory at scale, and sync-back has
no conflict resolution.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design.

MIT licensed.
