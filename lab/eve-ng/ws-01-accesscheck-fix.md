# Reply to Karim's handoff — WS-01 accesscheck fix

Goal unchanged: run `pandemo accesscheck` from **WS-01** against **APP-01** so Blue's
Suricata/Zeek/SOC detect it live. Mode **standalone** (no GRC — the point is detection).

Do the steps **in this order**. Step 0 first — it's the one that wastes a whole cycle if skipped.

---

## Step 0 — Resolve the APP-01 address (ground-truth from WS-01)

The repo is unambiguous: **APP-01 = `10.10.30.20`** (compose + the tool's own target list).
The API twin is `10.10.30.20:8090`. **`10.10.30.50` is not in the repo at all** — so before
anything, confirm which one WS-01 actually reaches:

```bash
for ip in 10.10.30.20 10.10.30.50; do
  echo -n "$ip/login -> "; curl -s -m5 -o /dev/null -w "%{http_code}\n" "http://$ip/login"
done
```

- Use whichever returns a real code (`200/30x/40x`, **not** `000`).
- If it's `.20` (expected) → the command as written is correct.
- If it's `.50` → the victim was deployed off-plan; either re-IP the container to `.20`
  (so it matches the repo and Sheghaf's command), or update **both** the command target and
  the config `login_url` to `.50` (see Step 3). Prefer re-IP to `.20` to stay aligned.

Allowlist already covers both (`10.10.30.0/24`), so either address is permitted.

---

## Step 1 — Install pandemo on WS-01 (Debian 13 / Python 3.13)

The bare `pip install` fails because Debian 13 marks the system Python
**externally-managed (PEP 668)**. **Use a venv** — that's the fix. Only runtime dep is
`pyyaml`, so this is tiny.

**Option A — with the temporary Cloud0 internet (simplest):**
```bash
python3 -m venv ~/pdm
~/pdm/bin/pip install pandemonium-red==0.3.3
~/pdm/bin/pandemo --help        # verify it runs
```

**Option B — fully offline (no internet on the attack box — cleaner):**
On any box with internet, grab the wheel + its one dep, copy the folder to WS-01:
```bash
pip download pandemonium-red==0.3.3 -d pdm-pkgs     # wheel is also in repo: red/dist/
# copy pdm-pkgs/ to WS-01, then on WS-01:
python3 -m venv ~/pdm
~/pdm/bin/pip install --no-index --find-links pdm-pkgs pandemonium-red
```
Option B avoids giving the attack box internet at all, so there's no "isolate again" risk.

---

## Step 2 — Isolate WS-01 (if you used Option A)

Remove the Cloud0 NIC so the **only** path is the lab NIC. Confirm the route to the target
goes through FW-CORE (that's what makes Blue see it):

```bash
ip route get 10.10.30.20        # must exit the lab NIC via the FW-CORE gateway, not Cloud0
```

---

## Step 3 — Run the attack (from `~/pdm`)

```bash
~/pdm/bin/pandemo --allowlist config/allowlist.yaml accesscheck http://10.10.30.20 \
  --config config/app-01.external.json --asset-id APP-01 --strategy both \
  --mode standalone --out out/
```

If Step 0 said the live address is `.50`, change the URL to `http://10.10.30.50` **and**
set the config's `login_url` to match:
```json
{ "login_url": "http://10.10.30.50/login", "resource": "/resource/{object_id}" }
```

---

## Step 4 — Confirm Blue detection

- A Blue case should open from Suricata/Zeek/SOC on the WS-01 → APP-01 traffic.
- Keep **SOAR dry-run** (no real block) — already set.
- `out/` will hold the Red-side report + SARIF for the video.

---

### Why this unblocks it
- (b) pip failure = PEP 668; the **venv** fixes it, no special packaging needed.
- Address ambiguity resolved by **testing from WS-01** instead of guessing; repo canonical is `.20`.
- No internet needed on the attack box at all (Option B), which also removes the isolation worry.
