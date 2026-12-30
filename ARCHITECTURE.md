# c9 — one userspace, many machines

A decentralized universal computer built from Plan 9 primitives: 9P, per-process
namespaces, `import`, `cpu`, `/srv`, factotum.

## 1. The idea

Everything collapses into one userspace. Logging in is one command; after
that, every computer is a folder you can cd into.

```
c9 login          # identity + agent + discovery + namespace, then a shell

/ -> root
/rishabh
/sanjeev

ls /              # presence: computers appear when they come online
cd /sanjeev       # join sanjeev — trust-on-first-use, no pin dance
                  # (the pin file is there if you want to revoke trust)
cd /rishabh       # pooling in rishabh
                  # the moment you are inside someone else's namespace, you are pooling

mkdir pool        # create folder -> pool
cd pool           # join the pool
exit              # logged out
```

There is no cluster to log into, no session to open, no scheduler to invoke.
There is one tree, and every operation is navigation:

- **Presence** is `ls /` — nodes appear when they come online, vanish when they
  leave. `c9 online` is dead.
- **Join** is `cd /sanjeev` — the walk itself dials the node, authenticates
  (TOFU key pin, auto-trusted on first use and audit-logged; broken pins
  always fail), and binds its resources into your namespace. `c9 join` is
  dead.
- **Leave** is `cd ..`. `c9 leave` is dead.
- **Create a pool** is `mkdir pool`. `c9 pool` is dead.
- **Join a pool** is `cd pool`. `c9 join pool` is dead.

`c9 login` is the only command anyone needs to remember. The agent,
registry, and namespace daemons all run inside it; the interactive shell
speaks 9P to the tree so `cd` into a machine works everywhere, and on
Linux the same tree mounts at `/` for any shell.

## 2. Principles

1. **Everything is a file; every resource is a 9P service.** CPU, memory, GPU,
   storage, and execution are exported as 9P file trees by a per-node agent.
2. **The namespace is the computer.** Your computer is the union of whatever is
   mounted in your per-process namespace. It grows with mounts, shrinks with
   unmounts. No login, no session object.
3. **Pooling is namespace composition.** A pool is a union directory. Joining a
   pool binds member resources into your namespace. There is no pooling API.
4. **The moment you are in someone else's namespace, you are pooling.** Walking
   into a node or pool dir is the whole act; everything after that — reading
   load, allocating a GPU, running a job — is ordinary file I/O.
5. **Decentralized by construction.** Every user composes their own `/`. The
   registry is rendezvous only: it holds pointers, never data. Kill it and
   established namespaces keep working.
6. **Zero-command UX.** Common actions fall out of `ls`, `cd`, `mkdir`, `cat`,
   `echo`. Complex actions are writes to control files, not new binaries.

## 3. The one tree

`/` is a flat userspace. Nodes and pools are peers; both are directories; both
are joined by walking into them.

```
/                            <- the userspace (per-user, composed locally)
├── rishabh/                 <- node: your own machine's exported resource tree
│   ├── addr                 <- dial address
│   ├── specs                <- capabilities (cores, mem, gpu, disk, os)
│   ├── load                 <- live metrics (loadavg, free mem, gpu util)
│   ├── who                  <- identity + pubkey
│   ├── cpu/ctl  mem/ctl     <- quota control files (cgroup-backed)
│   ├── gpu/0/ctl            <- open = allocate gpu, close = release
│   ├── disk/                <- volumes: mkdir creates, remove destroys, ctl resizes
│   ├── run/                 <- execution service (section 7)
│   │   ├── new              <- write job spec -> returns job id
│   │   └── 42/              <- job dir: start, stdout, stderr, wait, kill, where
│   ├── ns                   <- export of your namespace (recursive pooling)
│   └── ctl                  <- admin: limits, tokens, who may pool
├── sanjeev/                 <- node: appears the moment sanjeev is online
│   └── ... identical tree, relayed from sanjeev's agent
├── pool/                    <- pool: created by `mkdir pool`, name is yours
│   ├── ctl                  <- admission: open | token | invite
│   ├── members              <- one line per member node
│   ├── run/                 <- pool-level run: placement picks a member
│   ├── gpu/                 <- aggregated member GPUs
│   └── rishabh -> /rishabh  <- members bound in (synthetic links)
├── ml-lab/                  <- another pool, any name
└── srv/  net/  ...          <- standard, local
```

Rules:

- **Node dirs are auto-managed.** The registry mirror creates `/sanjeev` when
  sanjeev comes online, removes it when he leaves. A node dir is named `user`
  (`/sanjeev`), disambiguated to `user@machine` when the same user has several
  machines online; `who` always holds the full identity. Node names are
  reserved at the root; you cannot `mkdir` one.
- **Any other directory you create at `/` is a pool.** `mkdir pool` creates the
  pool and makes your node its first member. No flags, no config file.
- **`cd /rishabh` is pooling yourself.** Your own machine is just another node in
  the same tree — local and remote are one uniform view. `/rishabh` is not
  special-cased; it is your agent mounted at the root because it is you.
- Every node exports the same tree shape, so any machine's view of any other is
  uniform. That uniformity *is* the universal computer.
- Each user's `/` is composed locally, like a Plan 9 `namespace` file. There is
  no global root, no single point of failure, no authority.

## 4. How `cd` becomes join

Plan 9 does not let a server mutate a client's namespace (`mount(2)` is
per-process), so two mechanisms realize walk-as-join. Both present identical
semantics; they differ only in where the relay lives.

- **Gateway relay (MVP, all platforms).** The `c9 mount` daemon is already in
  your namespace. Walking into `/sanjeev` makes it dial sanjeev's agent,
  authenticate, and begin relaying 9P traffic: your file operations on
  `/sanjeev/...` are forwarded over one multiplexed connection. On Linux the
  tree is exposed via FUSE (`bazil.org/fuse`), so `cd` works in any shell with
  zero shell changes.
- **Namespace hook (native Plan 9, later).** rc's `cd` builtin checks the
  destination for a `ctlmount` marker and runs the equivalent of
  `import sanjeev / /n/sanjeev` first. This gives true per-process namespace
  import — lighter than relay, and enables bind tricks such as mounting
  sanjeev's `/gpu` *over* your `/gpu`.

Joining a pool is the same story: walking into `/pool` makes the mount daemon
relay pool-level operations to members and serve the aggregated `run`/`gpu`
views.

## 5. Components

One binary, `c9`, with subcommands. Everything speaks 9P2000 over TLS 1.3
(tcp/564); local daemons speak over unix sockets.

### 5.1 Node agent — `c9 serve`

Runs on every machine that contributes resources. It is the only component that
touches hardware, and it is the trust boundary that enforces all limits.

- `/addr /specs /load /who` — read-only facts; specs are generated at startup,
  load is sampled by the agent, never trusted input.
- `/cpu` `/mem` — cgroup v2 backed; writing a limit into `ctl` resizes your
  slice, reading reports usage.
- `/gpu/N/ctl` — `open` requests an allocation; `close` releases; `read` shows
  owner and load. **MVP: exclusive.** NVIDIA MIG slices are exposed as extra
  `/gpu/N` dirs — deterministic isolation with zero API change. Shared mode
  (MPS) arrives later as `echo mode shared > ctl`. `specs` carries the gpu list.
- `/disk` — zfs datasets (pluggable: btrfs, lvm); `mkdir` creates a volume,
  `remove` destroys, `ctl` resizes.
- `/run` — job execution, section 7.
- `/ns` — re-exports the node's own namespace (M7). Combined with the
  submitter's inherited namespace, this lets a job on sanjeev itself address
  `/pool/...` and `/rishabh/...` — what makes the system a universal computer
  rather than N independent machines.

### 5.2 Registry — `c9 registry`

A 9P file server that is pure rendezvous:

```
registry/
├── nodes/sanjeev/          <- heartbeat-updated dir: addr, pubkey, specs, load, ttl
├── nodes/rishabh/
└── pools/pool/             <- signed pool definitions
```

- Nodes heartbeat-attach every few seconds; entries expire after a TTL.
  Liveness is simply the presence of the directory — that is what `c9 online`
  used to be.
- Pools are **signed, sequenced definitions**: `{owner, seq, members, policy,
  sig}`. One writer per pool (the owner) means seq + signature form a total
  order — latest valid seq wins, gossiped member-to-member. The registry is a
  pure cache and may serve stale copies; clients verify sig + seq. No CRDT.
- Registries are discovered via mDNS (`_c9-reg._tcp`) or an explicit dial
  string; several may be federated, and the mount daemon merges their view.
- Registries may serve stale-but-valid definitions (a replay passes sig+seq),
  so on joining a pool the mount daemon cross-checks the definition against a
  member listed inside it and keeps the highest seq it sees.

### 5.3 Universal root — `c9 mount`

The synthetic filesystem you `cd` around in. A local, per-user 9P server that:

1. Mirrors registry state at `/` as one flat userspace — one dir per node, one
   dir per pool, side by side.
2. Relays on walk (section 4) — one multiplexed connection per node, shared by
   all your fids.
3. Serves pool dirs as unions of member resources; `mkdir` at `/` creates a new
   pool definition in the registry.

### 5.4 Auth — `c9 key` / factotum

Identities are `user@machine` with Ed25519 keypairs, modeled on factotum.
Names are **self-asserted and key-pinned** — no resolver, no authority. The
registry is a noticeboard: first pin wins per name; a conflicting key breaks
the pin and is flagged.

- `c9 key generate` stores keys in `~/.c9/keys` (or factotum proper on Plan 9).
- `Tauth/Tattach` carries a challenge signature. Keys are pinned on first use
  (TOFU); pins persist.
- **Pin confirmation is a file, not a command.** Walking into an unknown node
  succeeds but shows a `pin` file holding the fingerprint; every other
  operation errors until `echo yes > /sanjeev/pin` confirms. The walk never
  blocks on a dialog, so zero-command UX survives.
- **Pool membership is the capability.** To use a node's resources you must be a
  member of a pool the owner admitted, or hold a token written into the node's
  `ctl`. The agent validates signatures on every allocation: GPU open, run
  submit, quota write.

### 5.5 Scheduler

There is no scheduler daemon. Scheduling is a file service:

- `write /sanjeev/run/new` — explicit affinity: the job runs on sanjeev.
- `write /pool/run/new` — the mount daemon picks the least-loaded member from
  `/load` (MVP: greedy best-fit) and forwards; the member agent may reject to
  guard against overcommit.
- Constraints live in the job spec (`cores=4 mem=8G gpu=1`); placement is
  verifiable by reading the job's `where` file.

## 6. Pooling semantics

- **Join (`cd /sanjeev`).** Read access to the node tree is *observing*.
  **Pooling** begins when you allocate or execute: opening `gpu/0/ctl`, writing
  `run/new`, resizing a `cpu` quota. The moment the walk completes, remote
  resources are addressable in your namespace — no second step.
- **Leave (`cd ..`).** The mount daemon releases relay fids. Explicit
  allocations are reference-counted; unmounting while holding one warns the
  holding process (Plan 9 unmount behavior).
- **Detached work.** Jobs submitted with `detach=1` survive unmount and are
  reattached by id after remounting.
- **Failure model.** If a node dies while you are joined to it, its open fids
  return `disconnected` and readdir fails; the dir vanishes from `/` when the
  heartbeat expires. Joining is cheap, so retry is simply `cd` again.
- **Pools are not a filesystem.** A pool aggregates resources; data lives at
  nodes and is never replicated by joining. `/disk` volumes belong to their
  creator's key and live on the node that serves them (retention policy in the
  node's `ctl`).
- **Pool creation (`mkdir pool`).** Writes a signed definition into the
  registry; your node becomes the first member; admission policy lives in
  `/pool/ctl` (`open`, `token`, `invite`).
- **Recursive pooling.** A pooled node may itself pool others (`/ns`
  re-export): a job on sanjeev can address `/sanjeev/rishabh/...`. Two guards:
  pools aggregate only *direct* members — nested pools remain links, never
  flattened, so resources are never double-counted — and every forwarded
  request carries a hop counter (default cap 3); a node that sees its own id
  in the path refuses the cycle.

## 7. Execution model

Jobs are namespaced processes, modeled on `/proc` + `cpu(1)`:

```
{ echo 'image=oci://debian:latest cmd=/bin/sh cores=4 mem=8G gpu=1 detach=0'
  cat } <> /sanjeev/run/new
# the read on the same fid prints the job id -> /sanjeev/run/42/
cat /sanjeev/run/42/status     # pending | running | done | failed
cat /sanjeev/run/42/stdout     # streams, blocks like a pipe
cat /sanjeev/run/42/wait       # blocks until exit, prints status
echo kill > /sanjeev/run/42/ctl
```

9P has no write-return, so `run/new` uses the `/net/tcp` idiom: open it for
read+write, write the spec, then read the same fid to receive the id.

- `image` is a URI, resolved by the agent. `oci://debian:latest` pulls an OCI
  image into a runc bundle — the M3 path, where `image` is required;
  `9p://node/path` mounts a served rootfs (native nodes later).
- The agent starts jobs in an isolated container (runc/crun) inside the
  requested cgroup slice with the requested GPU device.
- **Namespace propagation (M7, the hard part).** A job inheriting the
  submitter's namespace means the agent must construct a container mount
  namespace whose `/pool` and `/rishabh` talk back through relays — 9P mounts
  inside containers. With it, a job on sanjeev can itself address `/pool/...`
  and `/rishabh/...`: a job is not "on" a machine, it is *at a mount point*.
  Image-less jobs (run directly in the inherited namespace) arrive with it.

## 8. Discovery

- **LAN (zero config):** mDNS `_c9._tcp` + `_c9-reg._tcp`. Nothing to
  configure; `ls /` just works on a LAN.
- **WAN:** point `c9 mount` at a registry dial string (or several). Registries
  federate by exchanging signed entries; pool definitions gossip
  member-to-member, so a registry outage degrades discovery but not capability.
- **Addressing:** node name = `user@machine`; the `addr` file holds the current
  dial string, so remotes reach you through NAT where possible (the registry
  relays signaling for holepunching).

## 9. Security

- TLS 1.3 + Ed25519 everywhere; TOFU pinning confirmed via the `pin` file,
  pins in factotum.
- Authz is capability-shaped: signed pool membership or owner-issued tokens;
  the agent validates signatures on every resource-affecting write.
- The agent is the trust boundary for hardware: it enforces cgroup, GPU, and
  disk limits and container isolation regardless of what any client claims.
- `/ns` export is gated: jobs carry only their own credentials, never the
  submitter's raw keys.
- Threat model: a malicious registry can misdirect — mitigated by pins and
  signed pool definitions. A malicious pool member is contained by agent
  enforcement. A compromised agent simply looks offline to everyone else.

## 10. Implementation plan (Go)

```
c9/
├── ARCHITECTURE.md
├── go.mod                        (module c9)
├── cmd/c9/                       one binary, subcommands
│   ├── serve/                    node agent
│   ├── registry/                 rendezvous server
│   ├── mount/                    universal root (9P server + FUSE)
│   └── key/                      identity management
├── internal/
│   ├── nine/                     thin 9P server scaffolding over 9fans.net/go
│   ├── tree/                     synthetic tree library (file = closure)
│   ├── agent/                    resource trees (cpu/mem/gpu/disk/run)
│   ├── exec/                     container glue (runc/crun, cgroups)
│   ├── registry/                 client + heartbeat
│   ├── auth/                     keys, pins, Tauth flow
│   └── fuse/                     bazil.org/fuse adapter
└── docs/
```

Dependencies: `9fans.net/go` (9P client/server), `bazil.org/fuse`,
`golang.org/x/*`, mDNS via `grandcat/zeroconf` or `hashicorp/mdns`.

Milestones:

1. **M0 — spec** (this document).
2. **M1 — node agent**: `/addr /specs /load /who` + mDNS publish; `ls /` shows
   all nodes (read-only presence).
3. **M2 — universal root**: registry mirror + relay-on-walk; `cd /sanjeev`,
   `cat /sanjeev/load`. TOFU pinning (the `pin` file) and self-signed TLS ship
   here — relay cannot exist without them.
4. **M3 — execution**: `/run` with container isolation, detach/reattach
   (`cd` into someone = pool them).
5. **M4 — pools**: `mkdir pool`, signed defs, admission, pool-level `run` with
   greedy placement.
6. **M5 — GPU + quota**: gpu ctl allocation, cgroup cpu/mem quotas.
7. **M6 — hardening**: capabilities and tokens, audit, admission control;
   9front-native namespace hook.
8. **M7 — namespace propagation**: `/ns` export, inherited submitter namespace,
   image-less jobs (9P mounts inside containers).

## 11. Decisions

1. **GPU: exclusive first.** `open /gpu/N/ctl` allocates exclusively; MIG
   slices appear as extra `/gpu/N` dirs (zero API change); MPS shared mode
   later via `ctl`. The interface never leaks the mode.
2. **Registry: pure cache, not a CRDT.** Node entries are TTL heartbeats; pool
   defs are `{owner, seq, members, policy, sig}` — single writer per pool makes
   seq+sig a total order; latest valid seq wins via member gossip.
3. **Images: URI, resolved by the agent.** `oci://` on Linux is the M3 path
   (image required); `9p://` rootfs and image-less jobs in the inherited
   namespace land with M7.
4. **Naming: `user@machine`, self-asserted, key-pinned.** No resolver, no
   authority; first pin wins, conflicts break the pin and get flagged. The dir
   shows `user`, disambiguated to `user@machine` on collision.
5. **Recursion: allowed with guards.** Pools aggregate direct members only
   (nested pools stay links); forwarded requests carry a hop counter (cap 3);
   nodes refuse cycles by seeing their own id in the path.
6. **TOFU confirmation is a file.** Unknown nodes show a `pin` file;
   `echo yes > pin` confirms — the walk itself never blocks on a dialog.


## 12. Agent execution gateway

The gateway in `internal/gateway` is the policy and evidence layer above c9's
execution service. It does not replace the namespace, execution, or identity
systems.

### Identity and policy

- Every action includes agent, user, tenant, task, tool, and resource identity.
- Credentials are HMAC-SHA256 signed, bound to all of those fields, valid for at
  most one hour, and single use. Replay of a consumed credential is rejected.
- Policies default to deny. External email/fetch actions require an admin-backed
  approval; secret exports are denied and logged. Cross-tenant actions are denied.
- Replay and audit endpoints require the admin key. Action credentials cannot be
  used for approval or administration.

### Execution and egress

- `JobEnv` passes only explicitly declared variables and the propagated
  namespace; host environment variables and credentials are not inherited.
- Workspace reads and writes reject absolute paths, traversal, and symlink
  escapes. Output is size-limited.
- OCI jobs use UID/GID 65534 and an isolated network namespace. OCI/runc startup
  has not been verified on this Windows host.
- Process and runc backends accept `timeout=<Go duration>` in the job spec.
- The HTTP fetch tool requires HTTPS, an exact host allowlist, and public IP
  destinations. Redirects receive the same checks.
- Development process execution is opt-in and strips the host environment. It
  is not presented as production gVisor isolation.

### Audit and replay

`events.jsonl` is a sequence of hash-chained events. Payloads are stored
separately with sensitive fields redacted. Events include the model/context
version, token counts, supplied cost, latency, identity, and effect. Opening an
existing log verifies the complete chain before appending.

Replay loads recorded actions and outputs, marks all external tool calls as
mocked, and never invokes those tools. `ReplayResult.external_calls` is zero by
construction. An unchanged fork must match the original outputs. One variable —
`model`, `context_version`, or `input` — may change per branch; fidelity and
changed-action counts are recorded. Replay provenance uses the original event
hash and branch ID.

### Measured evidence

`go run ./cmd/c9gateway-report -out reports -iterations 25` produces
`reports/gateway-report.json`. `C9_REPORT_DIR=/absolute/path/to/reports go test
./internal/gateway -run TestAdversarialSuite` additionally writes
`reports/security.json` for inclusion.

The current report covers gateway p50/p95 latency, development process startup,
concurrent sessions, audit recovery, 22 adversarial cases, false positives,
unsafe actions, and unchanged replay fidelity. Production dollar cost and OCI
startup are unmeasured; no physical multi-node migration or outside-team
production validation is claimed.
