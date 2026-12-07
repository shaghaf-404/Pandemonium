# Detection (Phase 3)

Three layers read the same normalized Blue events (`schemas/blue_event.schema.json`)
and write the same detection record (`schemas/detection.schema.json`):

| Layer | Where | What it catches |
|---|---|---|
| Rules | `pandemonium_blue/detect/sigma.py`, `detect/rules/sigma/` | known techniques, with the matched fields as the explanation |
| ML | `pandemonium_blue/detect/ml/` | malicious Zeek connections, with the top 5 SHAP features as the explanation |
| Deception | `pandemonium_blue/detect/deception/`, `detect/rules/sigma/deception/` | any touch of a honeytoken (near-zero false positives) |

`correlate.incidents_from_detections` groups every layer's detections into
incidents (same source or asset, split at 15 quiet minutes) in the shared
incident contract's shape.

## Quick start

```powershell
cd blue
python -m pip install -e ".[dev,ml]"
pandemonium-blue rules test          # 186 positive and negative cases
pandemonium-blue rules list          # 55 detecting rules with level and ATT&CK ids
pandemonium-blue detect var/normalized/unsw-0122/labeled.jsonl
pandemonium-blue results             # everything below, end to end (make results)
pandemonium-blue deception render    # honeytoken scripts for the lab hosts
```

`results` needs the Phase 2 outputs `var/normalized/cic-friday/labeled.jsonl`
and `var/normalized/unsw-0122/labeled.jsonl` (see
[normalize-label.md](normalize-label.md)). Each step is skipped when its
output is newer than its inputs; `--force` redoes all. On a 16 GB laptop the
rules take about 3 minutes over CIC Friday's 3 million events, and training
plus evaluation about 3 more. Training prints its progress (RandomForest val F1 every 20
trees, XGBoost validation AUC-PR every 10 rounds and the early stop).

## Rules

The engine implements the Sigma rule format on Blue events, so rules are
plain Sigma YAML with `logsource: {product: pandemonium, service: <sensor>,
category: <event category>}` and Blue field names (`source.ip`,
`details.url`, `network.conn_state` ...).

- Field modifiers: `contains`, `startswith`, `endswith`, `all`, `re` (with
  `i`, `m`, `s`), `cidr`, `gt`, `gte`, `lt`, `lte`, `exists`; wildcards `*`
  and `?`; keyword lists.
- Conditions: `and`, `or`, `not`, parentheses, `1 of`, `all of`, `them`.
  Old-style `| count()` aggregations are rejected; use correlations.
- Sigma v2 correlation rules (`event_count`, `value_count`, `temporal`) with
  `group-by` and `timespan`, in the same multi-document YAML. A base rule used
  only by a correlation does not alert on its own.
- One detection per rule and flow (or per correlation window and group), with
  up to 50 evidence event ids.

55 detecting rules (39 single-event rules and 16 correlations) in six folders:
network (scans, sweeps, floods, brute force, DNS tunnelling, backdoor ports),
web (SQLi, XSS, traversal, command and PHP injection, RFI, web shells,
scanners, brute force), LLM (prompt injection, system prompt extraction,
request flood), Windows (Kerberoasting, AS-REP roasting, password spray,
DCSync, privileged group change, log clearing, encoded PowerShell, LSASS
dump, PsExec, shadow copy deletion), Linux (reverse shell, shadow file read,
SUID, SSH key added, brute force, bulk PII read, log tampering, archive
exfiltration) and deception. Every rule has an ATT&CK tag.

Every rule file has a test file of the same name in `detect/rules/tests/`
with positive cases that must fire and negative cases that must not. Events
are written as small overrides of a default Zeek connection; `repeat`,
`every` and `vary` build bursts for correlations. CI runs them all
(`tests/test_detect.py`), and checks that every test event is a valid Blue
event.

Host rules (Windows, Linux, LLM) read fields the Wazuh mapper now copies into
`details` (`service_name`, `ticket_encryption`, `audit_key`, `command`,
`file`, `prompt` ...). They are tested but wait on lab telemetry for real
measurements; the public datasets are network-only.

## ML

Rows are Zeek connections. 119 features: the connection itself (duration,
bytes, packets, state, history flags, service, destination port), what Zeek
saw inside it (HTTP, DNS, TLS, files, SSH, joined by uid) and the behaviour
of its source, destination and pair over the last 60 and 300 seconds. IP
addresses, local/remote flags and the source port are left out so the model
cannot memorise hosts.

Split by time, not by row: each capture is cut into 2-minute blocks assigned
train, train, val, train, test in turn, so test flows never sit next to
training flows from the same second. Models are trained on both datasets
pooled, with weights so each dataset counts equally:

- RandomForest (200 trees, depth 24)
- XGBoost (up to 600 rounds, early stop on validation AUC-PR)
- IsolationForest (300 trees, trained on benign flows only)

Each threshold is the best-F1 point on the validation blocks, frozen before
the test blocks are scored. SHAP values come from XGBoost's exact TreeSHAP
(`pred_contribs`), so they add up to the model's log-odds.

## Results

All numbers come from `pandemonium-blue results` and live in
`experiments/`. Test blocks only.

| Dataset | Layer | Precision | Recall | F1 |
|---|---|---:|---:|---:|
| CIC-IDS2017 Friday | Sensor alerts (ET Open, Zeek) | 0.30 | 0.03 | 0.05 |
| CIC-IDS2017 Friday | Sigma rules (Blue) | 0.99 | 0.99 | 0.99 |
| CIC-IDS2017 Friday | XGBoost | 1.00 | 1.00 | 1.00 |
| CIC-IDS2017 Friday | Combined (all rules OR XGBoost) | 0.94 | 1.00 | 0.97 |
| UNSW-NB15 22 Jan | Sensor alerts (ET Open, Zeek) | 0.18 | 0.12 | 0.15 |
| UNSW-NB15 22 Jan | Sigma rules (Blue) | 0.67 | 0.49 | 0.57 |
| UNSW-NB15 22 Jan | XGBoost | 0.78 | 0.88 | 0.83 |
| UNSW-NB15 22 Jan | Combined (all rules OR XGBoost) | 0.50 | 0.99 | 0.67 |

What they say:

- The Blue Sigma rules beat the stock sensor signatures by a wide margin on
  both datasets; on CIC Friday they catch the port scan and DDoS almost
  completely but miss the botnet, which XGBoost and RandomForest catch.
- Supervised ML is strongest within a dataset. IsolationForest finds floods
  and scans on CIC (recall 0.81) but almost nothing on UNSW, where attacks look
  like normal single connections.
- Combining rules and ML gives near-total recall at the cost of the rules'
  (and sensors') false positives.
- Models do not carry over between datasets (E4): trained on CIC, F1 on UNSW
  is near 0, and the PSI of every top feature is far above 0.2. A model for
  the lab will need lab-shaped training data or rules first.
- Every UNSW false positive of the Sigma rules and of the ML models touches
  the dataset's attacker subnet 175.45.176.0/24: flows the ground-truth table
  does not list. Labels are kept as published and the table reports this.

Files:

| Path | Content |
|---|---|
| `experiments/e1-rules-vs-ml/` | layer table, recall per attack family, per-rule precision, confusion matrices, PR curves |
| `experiments/e4-cross-dataset/` | train on one dataset, test on the other; PSI drift |
| `experiments/e5-explanations/` | SHAP summary and importance plots, one explained alert per family, a review sheet of 30 alerts |
| `experiments/attack-coverage/blue-rules-layer.json` | ATT&CK Navigator layer of the rules |
| `docs/model_cards/` | one card per model |
| `var/detect/<dataset>/` | detections, ML detections, incidents (not committed) |
| `var/ml/` | features and models (not committed) |

## Honeytokens

`detect/deception/honeytokens.yaml` lists five tokens; each names the rule
that detects it, and a test checks that the rule contains the token:

| Token | Host | Detected by |
|---|---|---|
| `svc_sqlbackup`, a service account with an SPN | DC01 | any Kerberos service ticket for it (Kerberoasting) |
| `adm_helpdesk2`, an unused admin | DC01 | any logon or ticket request |
| `/srv/pii/payroll_2026_full_export.csv`, canary file | APP01 | auditd key `pdm_canary` (rule in `configs/auditd/pandemonium.rules`) |
| `pdm_live_...` API key in `/var/www/app/.env.backup` | WEB01 | the key in any request, log line or LLM prompt |
| `backup-vault.pandemonium.lab`, name in the same file | WEB01 | any DNS lookup |

`pandemonium-blue deception render` writes `var/deception/`: a PowerShell
script for DC01 (accounts with random passwords generated on the DC, SPN,
audit policy), a shell script for APP01 (synthetic canary rows and the auditd
watch) and one for WEB01 (the decoy `.env.backup` with a fresh fake key).
Nothing is deployed until the EVE-NG lab is up.
