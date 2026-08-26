# c9 — every machine, a folder

Log in once and every computer you own — or anyone shares — becomes a
folder you can `cd` into.

![c9 demo](demo.gif)

```
$ go install github.com/Skills03/universal-computer/cmd/c9@main
$ c9 login
logged in as rishabh@desktop-5sm9v72

/ % ls
lightning/  rishabh@desktop-5sm9v72/  team/  ws/
```

> ⭐ If this is interesting, starring the repo genuinely helps.

## What it is

A decentralized universal computer built on Plan 9's 9P protocol.
There are no `join`/`leave`/`online` commands — every operation is navigation:

| before | c9 |
|---|---|
| `c9 online` | `ls /` |
| `c9 join sanjeev` | `cd /sanjeev` |
| `c9 leave` | `cd ..` |
| `c9 pool` | `mkdir team` |
| `c9 join pool` | `cd team` |

The moment you are inside someone else's namespace, **you are pooling.**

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
/ws % cat report.txt            # written on the remote machine, now in your folder
trained on linux: y = 2.0090x + 0.8613, final loss 0.2616
```

- `/ws` — your workspace. It stages to the node before a job runs and
  syncs changes back after. Files live in your namespace; machines are
  pure compute. Transfer ceases to exist.
- `/run` — the scheduler as files: write a spec, read the job id, stream
  `stdout`, block on `wait`, signal with `kill`.
- pools — signed directories (`owner, seq, members, policy` + Ed25519
  signature). Membership is the capability.
- containers — `run image=oci://python:3.12` runs in runc with cgroup
  quotas and your workspace bind-mounted at `/ws`.

## One line to bring a machine online

```
$ c9 ship ssh://user@host
installing c9 ... (10.9 MB)
online as /hostname
```

## Security

- Every hop is TLS 1.3 with Ed25519 certificates; keys are pinned on
  first use and a changed key fails loudly, never silently.
- Capabilities, not logins: pool membership grants mutual use, leaving
  revokes it. Every resource-affecting write is gated and audited.
- The agent enforces cgroup, GPU, and container limits on its own
  hardware no matter what a client claims.

## Links

- 90-second demo: <https://universal-computer.com/demo>
- Architecture spec: [ARCHITECTURE.md](ARCHITECTURE.md)
- Book a walkthrough: <https://calendly.com/rishabhkharyal4/30min>

Tried it? Questions? **rishabh@universal-computer.com** — I reply in hours.
