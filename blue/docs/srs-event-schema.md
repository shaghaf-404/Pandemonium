# SRS canonical event schema (M05-04)

The Enterprise SRS v2.0 asks for one canonical JSON event with
`timestamp_utc, src_ip, dst_ip, host_id, user, process, mitre_hint, raw_log`.
Blue's detectors read its internal `BlueEvent` (`schemas/blue_event.schema.json`),
which nests endpoints; `pandemonium_blue/normalize/srs.py` gives every event in the
SRS's flat shape as well, frozen in `schemas/srs_event.schema.json`.

```
pandemonium-blue srs-export var/normalized/<run>/events.jsonl var/normalized/<run>/events.srs.jsonl
```

| SRS field | Blue field | ECS | OCSF |
|---|---|---|---|
| `event_id` | `event_id` (sha256 of the raw record, so duplicates share it) | `event.id` | `metadata.uid` |
| `timestamp_utc` | `timestamp` (UTC, ISO 8601, `Z`) | `@timestamp` | `time` |
| `src_ip`, `src_port` | `source.ip`, `source.port` | `source.ip`, `source.port` | `src_endpoint.ip`, `src_endpoint.port` |
| `dst_ip`, `dst_port` | `destination.ip`, `destination.port` | `destination.ip`, `destination.port` | `dst_endpoint.ip`, `dst_endpoint.port` |
| `host_id` | `destination.asset_id`, else `source.asset_id`, else host name or agent | `host.id` | `device.uid` |
| `user` | `destination.user`, else `source.user` | `user.name` | `actor.user.name` |
| `process` | `details.command`, else `details.image` | `process.command_line` / `process.executable` | `process.cmd_line` / `process.file.path` |
| `mitre_hint` | `mitre_technique` | `threat.technique.id` | `attacks[].technique.uid` |
| `raw_log` | the original line behind `raw_ref` when the file is present, else `raw_ref` itself (`raw_log_kind` says which) | `event.original` | `raw_data` |
| `sensor` | `sensor` (wazuh, suricata, zeek, fortigate, opnsense, ad, app) | `observer.type` / `event.module` | `metadata.product.name` |
| `category` | `category` | `event.category` | `category_name` |
| `severity` | `severity` | `event.severity` | `severity` |
| `exercise_run_id` | `exercise_run_id` | `labels.exercise_run_id` | `metadata.correlation_uid` |
| `attack_stage` | `attack_stage` (Red's `X-Attack-Stage`) | `labels.attack_stage` | `metadata.labels` |

Vendor sources mapped into it (`pandemonium_blue/normalize/mappers.py`):
Suricata `eve.json`, Zeek JSON and TSV logs, and Wazuh alerts, which carry
FortiGate and OPNsense/pfSense syslog, Windows Security and Sysmon
(eventchannel), auditd, auth.log (sudo) and file integrity events.

`exercise_run_id` and `attack_stage` are for joining Red's steps and scoring
only. They are never ML features (DEP-02, proved by
`tests/test_dep02.py`).
