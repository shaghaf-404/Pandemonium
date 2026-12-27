# All of Blue inside EVE: SOAR, AI and GRC beside the lab machines

Since 26 December 2026 the SOC runs with Docker on the EVE host, not on the PC. These are the files that ran there, with Blue
and GRC from main 7a6a4d3. They fit that one host: read them before you use them on another.

| File | What it does |
|---|---|
| `docker-compose.eve-soc.yml` | Small override for `blue/docker-compose.yml` and `grc/docker-compose.yml`: SOAR console, watcher, Ollama and GRC, with memory limits. Pages listen on the EVE host's 127.0.0.1 only |
| `Dockerfile.blue-ml` | Blue on a slim Python image, with the CPU build of XGBoost. No SHAP plots and no EVTX reader |
| `Dockerfile.ollama` | Official Ollama 0.13.5 without the GPU libraries |
| `get-ollama.sh`, `get-model.sh`, `fetch.py` | Download Ollama, `qwen2.5:3b` and `all-minilm`, and check every checksum |
| `eve/` | The settings for Wazuh, Suricata and Zeek that `soc.sh` loads from `blue/eve/`. Older form of `../eve.env` and `../docker-compose.eve.yml` |
| `soc.sh` | `start [run-id]`, `stop`, `status`. Always dry-run |
| `status.sh` | Every part in green or red, measured now. Changes nothing |
| `ml_live.py` | Scores the live Zeek flows with the trained XGBoost model, on request. The watcher does not use ML |
| `live/` | For one approved run: lets SOAR really use `isolate_host_core` on FW-CORE, then takes it away again |

On the EVE host this folder was `/opt/pandemonium-soc`, with the code in `src/` and the databases in `data/`.

## The real block

`live/live.sh on` was only used after Kareem's own yes, for one run. It needs two files that are not in the repo:

- `live/range.env` with SOAR's OPNsense key and secret, mode 600
- `live/soar.live.yaml`: a copy of `configs/soar/soar.yaml` with the three changes in `live/soar.live.diff`

`live/live.sh off` puts SOAR back in dry-run. The key file has to be moved away by hand, or by `../fedora/rehearsal.sh off`.

## Settings that matter

- Ollama needs `mem_limit: 3000m`. It was killed at 2600m.
- The watcher's window is 480 seconds. A new alert within 8 minutes joins the open case.
- The two files from `local-change/` are only needed with images built from 7a6a4d3 or older. The code has both changes now.
