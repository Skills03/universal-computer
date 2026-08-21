# c9 — demo video script (90 seconds)

Record with: OBS Studio, one screen, two terminal panes side by side.
Left pane: local `c9 shell`. Right pane: SSH into the remote box running `nvidia-smi -l 1`.
Big font, dark theme, no notifications. Burn the captions, no voiceover needed.

## Beat sheet

| t | on screen | caption |
|---|-----------|---------|
| 0:00 | both terminals, quiet | "my laptop. a GPU in a datacenter." |
| 0:08 | left: `c9 login` — log lines appear | "one command on each machine." |
| 0:14 | left: `ls /` shows ONE folder (own machine) | "computers are folders." |
| 0:20 | `c9 ship ssh://user@ssh.lightning.ai` — logs | "one line brings the GPU online." |
| 0:28 | `ls /` now shows `lightning/` | "it just appears at /" |
| 0:34 | `cd /lightning` — prompt changes | "cd into a computer." |
| 0:40 | `cat specs` — real cores/GPU shown | "that's the real hardware." |
| 0:46 | cut to /ws: show train.py exists locally | "your code stays where it is." |
| 0:54 | `mkdir team`, `echo 'join lightning' > team/ctl` | "mkdir makes a pool." |
| 1:00 | `cd team` → `run cmd=python3 train.py cores=2` | "run goes wherever the pool decides." |
| 1:06 | epochs stream in | "output streams back live." |
| 1:14 | `[done 0]` — cut to LEFT: `cat ws/report.txt` | "results land in your folder." |
| 1:20 | title card | "no scp. no docker. no rsync." |
| 1:24 | c9 login · universal-computer.com · github | "one namespace. every machine." |

## Exact commands (copy these)

```
c9 login                                  # left
ls /                                      # one folder
c9 ship ssh://user@ssh.lightning.ai      # right side machine comes up
ls /                                      # lightning/ appears
cd /lightning
cat specs
cd /ws
mkdir team
echo 'join lightning' > team/ctl
cd team
run cmd=python3 train.py cores=2
# ... epochs stream ...
# [done 0]
cat /ws/report.txt                        # back on the laptop, in your folder
```

## Production notes

- Record at 4K, crop tight to the terminal (no window chrome)
- Caption font: JetBrains Mono 28px, bottom-left, 90% white on black pill
- If `nvidia-smi -l` isn't available on the box, `htop` is fine — the point is "real machine, real load"
- End card: logo mark, `c9 login`, universal-computer.com, github link — 4 seconds
- Export two cuts: 90s full (site + emails) and 45s (X/LinkedIn)

## 45-second social cut

Keep beats: login (0:08) → ship (0:20) → ls shows lightning (0:28) → cd + specs (0:34-40) → run + epochs (1:00-1:06) → results back (1:14) → title (1:20). Drop the pool setup and the two-terminal intro.
