# Detection (Phase 3)

Three layers read the same normalized Blue events (`schemas/blue_event.schema.json`)
and write the same detection record (`schemas/detection.schema.json`):

| Layer | Where | What it catches |
|---|---|---|
| Rules | `pandemonium_blue/detect/sigma.py`, `detect/rules/sigma/` | known techniques, with the matched fields as the explanation |
| ML | `pandemonium_blue/detect/ml/` | malicious Zeek connections, with the top 5 SHAP features as the explanation |
| Deception | `pandemonium_blue/detect/deception/`, `detect/rules/sigma/deception/` | any touch of a honeytoken (near-zero false positives) |

Suricata adds one rule of our own, sid 9000501 in `configs/suricata/rules/local.rules`: repeated requests to `/resource/<id>`,
the pattern of broken access control (IDOR/BOLA). Its limits are in [known-limits.md](known-limits.md).

`correlate.incidents_from_detections` groups every layer's detections into
incidents (same source or asset, split at 15 quiet minutes) in the shared
incident contract's shape.

## Quick start

```powershell
cd blue
python -m pip install -e ".[dev,ml]"
pandemonium-blue rules test          # 264 positive and negative cases
pandemonium-blue rules list          # 67 detecting rules with level and ATT&CK ids
pandemonium-blue rules evtx          # Windows rules on public attack logs (below)
pandemonium-blue detect var/normalized/unsw-0122/labeled.jsonl
pandemonium-blue lateral var/normalized/lab/labeled.jsonl   # lateral movement graph (below)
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

67 detecting rules (45 single-event rules, 17 correlations and 5 honeytoken rules) in six folders:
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
`file`, `pipe_name`, `script_block`, `provider`, `prompt` ...).

### Windows rules on real attack logs

The network datasets carry no host logs, so the Windows rules are also run
over [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
(public, GPL-3.0, commit `4ceed2f`): 278 .evtx files, about 37,000 records,
each recorded while one attack technique ran. `collect/evtx.py` turns each
record into the alert Wazuh's `windows_eventchannel` decoder would produce,
so the records take exactly the lab path (Wazuh mapper, Sigma engine).

```powershell
git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES var/datasets/evtx-attack-samples/repo
pandemonium-blue rules evtx          # also part of `results` when the folder exists
```

For each rule, `detect/winlogs.py` names the sample files whose technique
it is meant to catch (from the file names, before looking at what fired).
Result: **22 of 28 target files caught** (DCSync 1/1, log cleared 2/2, LSASS
dump 11/13, PsExec-style services 6/7, privileged group change 1/2, encoded
PowerShell 1/2, password spray 0/1). The misses are telemetry the rules do
not read (Meterpreter hashdump, the SilentProcessExit dump, an admin group
change seen only in Sysmon registry events, a service created through the
registry), a spray sample with only two failed logons (below the rule's 10
accounts) and string-concatenation obfuscation without base64.

The first pass on these logs found real gaps, fixed before the numbers above:
Sysmon writes access masks zero-padded (`0x001fffff`), so the LSASS rule
caught 1 of 13; RDP's own event 104 looked like a log clear; PsExec through
named pipes and the `ADMIN$` share, and PowerShell script block logs (4104),
were not covered. Each fix has its own test case.

33 detections fired in samples made for other techniques; they are listed in
`experiments/windows-attack-samples/README.md`, and all are real activity in
the recording: 24 are a genuine log clear (1102 or 104 from the Eventlog
provider) that the sample's author made before capturing, 4 are encoded
PowerShell or a download cradle the attack used, 4 are attacker tools opening
LSASS with read access, and the shadow-copy rule fired on Atomic Red Team's
`vssadmin delete shadows`. One false positive found on the way (services.exe
querying LSASS) is now filtered.

Linux and LLM rules are tested with synthetic events only; no public dataset
matches our auditd and app log shapes, so they get measured in the lab.

## Lateral movement graph

`detect/lateral.py` (SRS M06-02) treats each host as a node and each remote admin session as a timed edge, and looks
for two shapes no single event shows:

| Shape | Raised when | Severity |
|---|---|---|
| Pivot | A opened a session to B, and B then opened one to C, inside one window (an hour by default) | high |
| Fan-out | one lab host opened sessions to 4 or more lab hosts in 10 minutes | medium |

Edges come from successful logons in host logs (sshd, Windows 4624 types 3 and 10), Zeek SSH records with a successful
logon, and Zeek connections that carried data both ways on ports 22, 135, 445, 3389, 5985 or 5986. The explanation
lists every hop with its time, technique and whether it was a logon or only a connection. JUMP-01 is expected to reach
every host, so it is never the pivot or the fan-out source.

FW-CORE, CORE-SW and CTRL-BLUE each count as one node. A device writes its name in its sign-in log and uses one of
several addresses for its next session, so `hosts` in `configs/assets/lab-assets.json` joins the two. GRC does not list
these devices, so the case names the nearest asset before them, for example WS-01 in WS-01 to CORE-SW to CTRL-BLUE.
SOAR refuses to isolate a management address.

The case watcher runs it on the events it holds, which are Wazuh alerts, so live it sees logons, not every connection.
It keeps events for its own window (15 minutes by default), so a slower chain is missed.

What it is not:

* It is not a trained model. The thresholds are set by hand and the ML models did not change, so no published result
  changed either. `pandemonium-blue detect` does not run it.
* It was checked on scripted sessions, on Zeek's records of one generated capture, and once in the running Docker stack,
  where two test sign-in lines sent to Wazuh opened one case. In EVE it found one SSH chain from WS-01 through two
  stand-in hosts. On two days of
  CIC-IDS2017 it raised no false alarm in 4,557 normal sessions, but that network has no host in the middle of a
  possible chain, so the false-alarm rate of the pivot shape is **still unknown**
  ([lateral-graph](../experiments/lateral-graph/README.md)). Every detection is therefore marked uncertain, and SOAR never acts on it without a person.
* A pivot through a web exploit instead of a logon does not give the first hop. Port forwarding inside one session
  is not seen.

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
  does not list. The headline keeps the labels as published; E1 adds a
  sensitivity check that scores every layer again with all traffic of those
  hosts counted as malicious. Then the Blue rules, RandomForest and XGBoost
  all have zero false positives on UNSW (precision 1.00), while the stock
  sensor alerts keep 273.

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
