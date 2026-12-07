# Normalize and label (Phase 2)

Turns raw sensor output into one validated event stream, then marks each
event malicious or benign from ground truth. Everything downstream (rules,
ML, metrics, the report) reads only these files.

```
 var/offline/<run>/suricata/eve.json ┐                      ┌─▶ events.jsonl     validated Blue events
 var/offline/<run>/zeek/*.log        ├─▶ normalize ─────────┼─▶ rejects.jsonl    raw_ref + reason, one per bad record
 Wazuh indexer / alerts.json         ┘   map, dedup, late,  └─▶ normalize.json   counts, sha256, inputs
                                         run id, assets,
 Red step log, run windows ─────────────▶ validate
 CIC-IDS2017 / UNSW-NB15 ground truth ──▶ label ────────────────▶ labeled.jsonl + labeled.labels.json
                                                    correlate ──▶ groups.jsonl (by run and asset)
```

## Commands

```powershell
# a lab replay (or a live capture folder)
pandemonium-blue normalize var/offline/smoke --out var/normalized/smoke
# everything Wazuh saw since a time, plus the live sensor files
pandemonium-blue normalize --wazuh-indexer --since 2026-12-04T00:00:00Z --eve var/suricata/eve.json --zeek var/zeek --out var/normalized/live
# a public dataset: every replay folder under it, tagged from replay.json
pandemonium-blue normalize var/offline/cic-ids2017/tuesday --out var/normalized/cic-tuesday

pandemonium-blue label var/normalized/smoke/events.jsonl --steplog red-steps.jsonl --runs runs.jsonl
pandemonium-blue label var/normalized/cic-tuesday/events.jsonl --cic-flows var/datasets/cic-ids2017/labels --cic-schedule
pandemonium-blue label var/normalized/unsw/events.jsonl --unsw-gt var/datasets/unsw-nb15/NUSW-NB15_GT.csv

pandemonium-blue correlate var/normalized/smoke/labeled.jsonl
```

`normalize --strict` exits 1 if anything was rejected (use it in CI and
before freezing a dataset). It always exits 1 if a record is unaccounted for,
which would be a bug.

## The event

`schemas/blue_event.schema.json` (draft-07, `additionalProperties: false`).
The core fields are the master plan's; the rest are optional and only
written when the sensor has them.

| Field | Meaning |
|-------|---------|
| `event_id` | `evt-` + first 16 hex of SHA-256 over the raw record (keys sorted). Same record, same id. |
| `timestamp` | When it happened, UTC ISO 8601 with `Z`. For a Suricata alert read from Wazuh this is the sensor's time, not Wazuh's. |
| `sensor` | Who saw it: `suricata`, `zeek`, `wazuh`, `fortigate`, `opnsense`, `ad`. |
| `via` | Collector it came through when that is not the sensor, for example `wazuh`. |
| `kind` | `alert` (a rule fired), `event` (an observation), `metric` (sensor health), `state` (SCA, inventory). |
| `category` | One vocabulary across sensors, see `normalize/categories.py`: `web_attack`, `scan`, `brute_force`, `flow`, `dns`, `http`, ... |
| `source`, `destination` | `ip`, `port`, `host`, `asset_id`, `user`. Packet direction as the sensor reported it. |
| `asset_criticality` | The highest criticality of the assets the event touches. |
| `exercise_run_id`, `run_id_source` | The round, and how it was found (below). |
| `community_id`, `flow_ref` | Flow keys: Community ID (shared by Suricata and Zeek) and the sensor's own flow id (`zeek:<uid>`, `suricata:<flow_id>`). |
| `rule_id`, `rule_name`, `severity`, `mitre_technique`, `message` | From the alert: Suricata sid and signature, Wazuh rule id and level, Zeek notice. |
| `network` | Flow features for ML: `start`, `end`, `duration`, `bytes_out/in`, `packets_out/in`, `state`, `history`, `local_source/destination`. `*_out` is what the source sent. |
| `details` | The few protocol fields rules match on: `url`, `method`, `user_agent`, `query`, `sni`, `sha256`, `event_code`, ... |
| `dataset` | `cic-ids2017/tuesday` for public-dataset replays, from `replay.json`. |
| `late` | Reached the collector more than `--late-window` (120 s) after it ended. Kept, never dropped. |
| `label`, `label_source`, `attack_class`, `finding_id` | Set by the labeler only. |

### Sensor mapping

| Source | Read from | Becomes |
|--------|-----------|---------|
| Suricata `alert` | eve.json or Wazuh | `kind=alert`, category from the classtype (signature keywords when the classtype says little), `rule_id` = sid, severity 1/2/3 = high/medium/low, technique from `metadata.mitre_technique_id` |
| Suricata `flow`, `http`, `dns`, `tls`, `fileinfo`, ... | eve.json | `kind=event`, category by protocol, flow counters in `network` |
| Suricata `stats` | eve.json | skipped (counted) |
| Zeek `conn` | conn.log | `category=flow`, `network` from duration, bytes, packets, `conn_state`, `history`, `local_orig/resp` |
| Zeek `http`, `dns`, `ssl`, `files`, `ssh`, ... | *.log (JSON or TSV) | `kind=event`, `details` per protocol |
| Zeek `notice` | notice.log or Wazuh | `kind=alert` (or `metric` for CaptureLoss), category and technique by note |
| Zeek `known_*`, `software` | *.log | `kind=state` (drop with `--no-state`) |
| Zeek `capture_loss`, `stats` | *.log | `kind=metric`, skipped unless `--include-metrics` |
| Wazuh host alerts | indexer or alerts.json | `sensor=wazuh` (`ad` for DC-only Windows event ids, `fortigate`/`opnsense` by decoder), destination is the agent host unless the log names a destination IP, category from rule groups, severity from level (12+ critical, 8+ high, 4+ medium) |
| Wazuh SCA, manager events | indexer | `kind=state` |

## Normalizer rules

Every record read ends in exactly one bucket, and `normalize.json` proves it
(`"accounted": true`). That is the Phase 2 gate: 100% of events validate or
are counted as rejected.

| Bucket | When | Counted as |
|--------|------|------------|
| emitted | mapped, enriched and valid | `emitted` |
| duplicate | same `event_id` seen before (a re-replayed file, an indexer re-read) | `duplicates` |
| cross-path duplicate | the same sensor record seen twice by different paths, for example a Suricata alert from eve.json and again from Wazuh; the first copy wins (`--no-cross-path-dedup` keeps both) | `cross_path_duplicates` |
| skipped | valid but not an event: Suricata stats, Zeek loaded_scripts, metrics unless asked for | `skipped` by reason |
| rejected | not JSON, unreadable fields (bad IP, port, time), or fails the schema | `rejected` by reason, one line in `rejects.jsonl` with the `raw_ref` |

`integrity_rate` (emitted over event records) is the S7 event-integrity
number. Duplicates and late events are not errors.

**Late events.** Lateness needs an arrival time: Wazuh's own timestamp for
anything read from Wazuh, or the clock with `--live` when tailing files as
they are written. A flow's end time is used, so a long connection is not late
just because it started long ago. Offline replays have no arrival time and
are never late.

### Run-id join

In the master plan's order of preference:

1. **header**: `X-Exercise-Run-Id` (Suricata `request_headers`, the raw
   request in an alert payload, Zeek's `exercise_run_id` from
   `configs/zeek/site/pandemonium/run-id.zeek`), or a `run-NNNN` tag in the
   user agent.
2. **flow**: another record of the same flow had a header. Zeek uid links
   http.log to conn.log, Community ID links Zeek to Suricata. Zeek logs are
   read with conn.log last so this works in one pass.
3. **steplog**: a step in Red's log with the same source and target (either
   direction, so replies count) within `--slack` seconds of its window.
4. **fixed**: `--run-id`, for a capture known to be one run.
5. **window**: the orchestrator's round window, only when exactly one round
   was open.

### Assets

`configs/assets/lab-assets.json` is a **placeholder** inventory in GRC's
`asset_profile` format (`ip`, `hostname`, `criticality_tier`), with Blue's
guesses for host IPs and criticality. Replace it with GRC's real list, or
point `--assets` at it. Each endpoint is matched by IP, then host name
(`web-01.dmz.lab`, `WEB-01` and `web-01` all match). The `hosts` map names
non-assets like RED-01 for display.

## Labeler

Ground truth sources, stacked in the order given on the command line:

| Source | Option | Covers | Malicious when |
|--------|--------|--------|----------------|
| `red-steplog` | `--steplog`, `--runs` | events of a run in the log or in a run window | inside a successful step's window ± `--slack`, between its source and target (IP or asset, port if given) |
| `cic-ids2017-cns2022` | `--cic-flows` | events tagged `cic-ids2017/*` | the 5-tuple matches a corrected CSV flow (either direction) whose span overlaps ± `--tolerance` |
| `cic-ids2017-schedule` | `--cic-schedule` | events tagged `cic-ids2017/*` | between a published attacker and victim inside the attack window ± 300 s (`datasets/labels/cic-ids2017-schedule.json`, converted to UTC) |
| `unsw-nb15-gt` | `--unsw-gt` | events tagged `unsw-nb15/*` | the 5-tuple and protocol match a `UNSW-NB15_GT.csv` row whose `Start time`..`Last time` overlaps |

For each event the first source with a matching record decides (an explicit
BENIGN row decides too). If sources cover the event but none has a record,
it is benign. Events no source covers, and every `metric` or `state` event,
stay unlabeled, so they never count as true negatives by accident. Existing
labels are always rebuilt, never trusted.

**CIC-IDS2017 "Attempted" flows.** The CNS 2022 relabelling marks flows of
an attack that carried no effective payload as `<attack> - Attempted`, and
its authors say these must never be a class of their own. Default
`--attempted benign` labels them benign but keeps `attack_class` so they can
be analysed; `malicious` and `skip` (fall through to the next source) are
there for the ablation.

**Lab events are not a training set.** Labels from Red's step log score live
detection (confusion matrix, MTTD). The ML training data comes only from the
public datasets, replayed through our own sensors.

`labeled.labels.json` is the frozen record of a labeled dataset: input and
output SHA-256, each ground-truth source with its row counts, and the label
counts by source, attack class and dataset.

### Getting the ground truth

| Dataset | Files | Where |
|---------|-------|-------|
| CIC-IDS2017 corrected | `CICIDS2017_improved.zip` (328 MB): `monday.csv` ... `friday.csv` | https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html |
| UNSW-NB15 | `UNSW-NB15_GT.csv` (sometimes `NUSW-NB15_GT.csv`) | the dataset's SharePoint folder, https://research.unsw.edu.au/projects/unsw-nb15-dataset |

Put them under `var/datasets/<dataset>/labels/`. The corrected CSVs are in
UTC; for the original CIC CSVs (local time, different column names) the
loader refuses rather than guessing.

## Correlation

`correlate` groups alert and event records by `(exercise_run_id, asset_id)`
and splits a group after `--gap` seconds (900) of silence. Each group lists
its events, sensors, categories, techniques, Red findings and label counts.
Phase 3 turns groups that contain detections into incidents.

## Throughput

About 5,000 records per second per core on a laptop with the dev stack
running (mapping, validation and dedup included). Memory grows with the dedup
set, roughly 150 bytes per event: about 450 MB for a CIC-IDS2017 day of 3 million records.
