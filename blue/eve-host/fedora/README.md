# The EVE lab on Fedora

These scripts ran the whole lab on one laptop from 26 December 2026: the EVE VM under KVM, five machines, ten containers and
the team VPN. They were written for Kareem's laptop. Read a script before you run it.

**What was checked:** the originals ran on that laptop. For the repo, the private values of `lab.sh` moved to `lab.env` and three
file paths changed. After that the scripts were only syntax-checked.

## Setup

1. Copy this folder to `~/pandemonium`. The scripts use that path.
2. Copy `lab.env.example` to `lab.env` and fill it in.
3. Add the files that are not in the repo (below).

The Windows drive with the EVE VM is only opened read-only. Every change goes to `vm/eve-overlay.qcow2`.
`lab.sh` starts EVE only if at least 6 GB are free in the folder of that file.

## Scripts

| File | What it does |
|---|---|
| `Start.sh` | Starts what is not running, checks it, opens the live screen and the pages. Took 5 min 26 s after a laptop restart |
| `Stop.sh` | Shuts everything down properly. Waits for DC-01 and never forces a machine off |
| `Status.sh`, `live/` | The live screen: lab status, detections and cases, DC-01's events, firewall and network, connection test |
| `Attack.sh` | Harmless port check and web requests from WS-01 to a test web server |
| `LinuxAttack.sh` | Nine harmless steps on WS-01 with made-up files, removed again |
| `RealBlock-ON.sh`, `RealBlock-OFF.sh` | Lets SOAR really isolate a host for one run, after a typed yes. Goes off by itself after 30 minutes |
| `rehearsal.sh` | The steps behind those two, and `check`, which changes nothing |
| `full-test.sh` | One dry-run pass: every part, one attack, the case |
| `WS01-Password.sh` | Sets a new password for WS-01's user. It is typed hidden and not stored |
| `lab.sh` | The single steps: `start-all`, `stop-all`, `status`, `ssh`, `webtest` and others |
| `vpn.sh` | `on`, `off`, `check`. Plugs the VPN card in only after CTRL-BLUE's guard passed a test |
| `vm/dc01-disc.sh` | Puts a read-only disc with the harmless Windows chain into DC-01. A person starts it there |

## Not included

- `vm/lab_cfg`, `vm/lab_kh`, `eve_kh` and all keys
- `vpn_try.sh`, which joins the team VPN
- `mon.py`, which talks to a machine's QEMU monitor
- `vm/ctrl_blue_guard.vy`: copy it from `../lab-scripts/lab-start/`
- `vm/dc01-demo.iso`: a disc made of `vm/dc01-disc/START-CHAIN.cmd` and `../lab-scripts/lab-tests/step5-chain.ps1`
- The machine images, the overlay and the recordings
