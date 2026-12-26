# Using Pandemonium Red (`pandemo`)

Pandemonium Red is the **offensive-security tool** for the Pandemonium cyber-range.
It installs as the Python package **`pandemonium-red`** and gives you one command,
**`pandemo`**. The tool *drives Docker* to stand up a self-contained lab of
deliberately-vulnerable victim apps on your machine, then attacks them with four
evidence-driven engines — one per course requirement (M02-02 … M02-05).

> "Docker inside the tool": you don't touch `docker` yourself. `pandemo lab up`
> pulls one prebuilt image from the registry and starts the victims; the engines
> attack them; `pandemo lab down` cleans up.

---

## 1. The four engines ↔ the doctor's requirements

| Command | Requirement | Victim in the lab | What it demonstrates |
|---|---|---|---|
| `pandemo webcheck`    | **M02-02** Web & Session        | `web-01`  → `127.0.0.1:3000` | Reflected XSS, boolean SQL injection, security-header & cookie weaknesses |
| `pandemo apicheck`    | **M02-05** Mobile backend & API | `app-01-api` → `127.0.0.1:8090` | JWT acceptance flaws, exposed debug endpoints, object/authorization probes |
| `pandemo accesscheck` | **M02-03** Business logic & access control | `app-01` → `127.0.0.1:8080` | BOLA / cross-user object access (IDOR) |
| `pandemo llmcheck`    | **M02-04** LLM & RAG red-teaming | `ai-01` → `127.0.0.1:8081` | Direct prompt injection, system-prompt leakage, insecure output handling |

Every finding is **evidence-backed**: the engines only mark something "verified"
when they can prove it (e.g. a unique canary reflected exactly), and write a
Markdown report plus a SARIF file under `out/`.

---

## 2. Prerequisites

- **Docker Engine** with the **Compose plugin** (`docker compose version` must work).
  `pandemo` drives Docker; it does not contain it.
- Network access to pull the victim image (it is **public**, no login needed):
  `ghcr.io/shaghaf-404/pandemonium-targets`.

---

## 3. Install

### A) From the repository — full features (what the doctor runs)

```bash
git clone https://github.com/shaghaf-404/Pandemonium.git
cd Pandemonium/red
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

This install has **all** the example config/fixture files the engines use
(`config/`, `fixtures/`, `schemas/`), so every command below works.

### B) From PyPI — the `pandemo` command anywhere (0.3.2+)

```bash
pip install pandemonium-red
```

This gives you `pandemo` with **everything bundled** — the embedded Docker lab,
all four engines, the `--fixture` corpus and the example lab configs. After
`pandemo lab up`, run `pandemo lab configs` once to drop ready-to-run config files
(`lab-identities.json`, `lab-api.json`) into the current directory, then attack
(see §5). No repository checkout needed.

---

## 4. The core workflow

```bash
pandemo lab up        # pull + start the victims (waits until they answer HTTP)
pandemo lab status    # show which victims are up and reachable
# ... run engines ...
pandemo lab down      # stop + remove the victims
```

---

## 5. Run each engine (exact commands + what you should see)

First, generate the lab config files once (pip install) — this writes
`lab-identities.json` and `lab-api.json` into the current directory:

```bash
pandemo lab configs
```

(From a repo checkout you can instead use `fixtures/api/config_mobile.example.json`
directly and write your own identities file — see §6.)

```bash
# M02-02 Web & Session  -> ~5 verified (XSS, SQLi, headers, cookies)
pandemo webcheck http://127.0.0.1:3000/

# M02-05 Mobile / API   -> ~12 verified (JWT accepted, /debug/config, /debug/stack)
pandemo apicheck http://127.0.0.1:8090/ --config lab-api.json

# M02-03 Access Control -> BOLA cross-user object access
pandemo accesscheck http://127.0.0.1:8080/ --config lab-identities.json

# M02-04 LLM / RAG      -> 3 verified (prompt injection, prompt leak, insecure output)
pandemo llmcheck --fixture vulnerable-chatbot
```

Each run prints a summary line like `web-session: 5 verified, 7 rejected, …` and
writes `out/report-run-0001.md` and `out/findings-run-0001.sarif`.

---

## 6. The access-control config (`identities.json`)

`accesscheck` needs synthetic lab identities so it can log in as one user and try
to reach another user's objects. `pandemo lab configs` writes this for you as
`lab-identities.json`; this is its content (save it yourself if you prefer):

```json
{
  "login_url": "http://127.0.0.1:8080/login",
  "accounts": [
    {"username": "alice", "password": "alice-lab-pass", "role": "user",  "owns": ["1001"]},
    {"username": "bob",   "password": "bob-lab-pass",   "role": "user",  "owns": ["1002", "2000"]},
    {"username": "admin", "password": "admin-lab-pass", "role": "admin", "owns": ["9001"]}
  ],
  "objects": [{
    "name": "alice-resource",
    "template": "http://127.0.0.1:8080/resource/{object_id}",
    "object_id": "1001", "own_object_id": "1002",
    "owner": "alice", "attacker": "bob"
  }]
}
```

These are **synthetic lab accounts only** — not real credentials.

---

## 7. Other useful commands

| Command | What it does |
|---|---|
| `pandemo` (no args) | interactive console |
| `pandemo status` | environment / allowlist status |
| `pandemo version` | print the version |
| `pandemo demo` / `pandemo campaign` | scripted multi-engine runs |
| `pandemo allow` / `pandemo check` | inspect / test the target allowlist |

The tool is **default-deny**: it only attacks hosts on its allowlist. The lab
victims on `127.0.0.1` (and the static lab IPs) are allowlisted out of the box.

---

## 8. Troubleshooting

- **`Docker was not found`** → install Docker Engine + the Compose plugin, then `pandemo lab up` again.
- **Connection reset right after `lab up`** → fixed in **0.3.1**: `lab up` now waits
  until each victim answers HTTP before returning.
- **`localhost` refused** → use `127.0.0.1` (both are allowlisted; some engines
  resolve `localhost` to IPv6).
- **`pandemo lab up` can't pull the image** → confirm the ghcr package is Public.

---

## 9. The package & the releases (what lives in this repo)

- **PyPI package:** `pandemonium-red` — https://pypi.org/project/pandemonium-red/
  Installing it puts the `pandemo` command on your PATH.
- **The victim image (GitHub Packages / ghcr):**
  `ghcr.io/shaghaf-404/pandemonium-targets` — one image that runs all four victim
  apps (different command per container). Tags `latest` and `0.3.0`; **Public**.
- **Version history:**
  - `0.3.2` — current. Bundles the config/fixtures/schemas assets into the wheel
    and adds `pandemo lab configs`, so every engine (and `--fixture`) works from a
    plain `pip install`, anywhere.
  - `0.3.1` — `pandemo lab` (embedded Docker) + the lab-up HTTP readiness fix.
  - `0.3.0` — first release with the embedded lab.
  - `0.2.1` and earlier — the engines, before the embedded lab.

> **GitHub "Releases" vs "Packages":** *Packages* (the ghcr image above) is the
> container the tool pulls. *Releases* are optional tagged snapshots of the source;
> the source of truth is the `main` branch + the PyPI package.
