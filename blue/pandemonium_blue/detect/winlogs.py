"""Windows rules against public attack logs (EVTX-ATTACK-SAMPLES).

The public network datasets carry no host logs, so the Windows rules are
measured on EVTX-ATTACK-SAMPLES (github.com/sbousseaden/EVTX-ATTACK-SAMPLES,
GPL-3.0): about 280 .evtx files, each recorded while one attack technique ran.
Every record goes through the same path as lab data (Wazuh alert shape, Wazuh
mapper, Sigma engine), one file at a time.

``TARGETS`` lists, for each Windows rule, the sample files whose recorded
technique that rule is meant to catch (chosen from the file names and the
repository's folders, not from what fired). A target counts as caught when
its rule fires anywhere in the file. Detections in other files are listed
separately for review: many are real (the samples' authors often cleared the
log before recording, and several attacks use encoded PowerShell on the side).

    git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES var/datasets/evtx-attack-samples/repo
    pandemonium-blue rules evtx
"""
from __future__ import annotations

import csv
import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

from ..replay.compose import BLUE_DIR
from .ruletest import SIGMA_DIR
from .sigma import Detector, RuleSet

SAMPLES_DIR = BLUE_DIR / "var" / "datasets" / "evtx-attack-samples" / "repo"
OUT_DIR = BLUE_DIR / "experiments" / "windows-attack-samples"
SOURCE = "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES"

#: Rule file stem -> sample file name fragments the rule is meant to catch.
TARGETS: dict[str, list[str]] = {
    "win_dcsync": ["CA_DCSync_4662"],
    "win_log_cleared": ["DE_104_system_log_cleared", "DE_1102_security_log_cleared"],
    "win_lsass_dump": [
        "sysmon_10_11_lsass_memdump", "sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords",
        "sysmon_rdrleakdiag_lsass_dump", "sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump",
        "sysmon_10_1_memdump_comsvcs_minidump", "sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection",
        "sysmon_3_10_Invoke-Mimikatz_hosted_Github", "CA_hashdump_4663_4656_lsass_access",
        "Powershell_4104_MiniDumpWriteDump_Lsass", "tutto_malseclogon", "DE_BYOV_Zam64_CA_Memdump_sysmon_7_10",
        "CA_sysmon_hashdump_cmd_meterpreter", "LsassSilentProcessExit_process_exit_monitor_3001_lsass",
    ],
    "win_psexec_service": [
        "LM_Remote_Service02_7045", "sysmon_privesc_psexec_dwell", "DE_renamed_psexec_service_sysmon_17_18",
        "LM_renamed_psexecsvc_5145", "LM_REMCOM_5145_TargetHost", "LM_sysmon_psexec_smb_meterpreter",
        "System_7045_namedpipe_privesc",
    ],
    "win_privileged_group_add": ["Network_Service_Guest_added_to_admins_4732",
                                 "sysmon_local_account_creation_and_added_admingroup_12_13"],
    "win_password_spray": ["kerberos_pwd_spray_4771"],
    "win_encoded_powershell": ["exec_emotet_ps_4104", "phish_windows_credentials_powershell_scriptblockLog_4104"],
    # Added for the Enterprise SRS v2.0 (M05-02): 4688/process LOLBins, WMI and registry persistence.
    "win_lolbin_proxy_execution": [
        "exec_sysmon_lobin_regsvr32_sct", "exec_sysmon_1_lolbin_renamed_regsvr32_scrobj",
        "sysmon_mshta_sharpshooter_stageless_meterpreter", "exec_sysmon_1_11_lolbin_rundll32_openurl_FileProtocolHandler",
        "exec_sysmon_1_11_lolbin_rundll32_shdocvw_openurl", "exec_sysmon_1_11_lolbin_rundll32_zipfldr_RouteTheCall",
        "exec_sysmon_1_lolbin_rundll32_advpack_RegisterOCX", "exec_sysmon_1_rundll32_pcwutl_LaunchApplication",
        "exec_sysmon_1_lolbin_pcalua", "exec_msxsl_xsl_sysmon_1_7", "sysmon_11_1_lolbas_downldr_desktopimgdownldr",
        "sysmon_1_persist_bitsjob_SetNotifyCmdLine", "sysmon_lolbas_rundll32_zipfldr_routethecall_shell",
    ],
    "win_wmi_spawned_shell": ["LM_wmiexec_impacket_sysmon_whoami", "LM_WMI_4624_4688_TargetHost"],
    "win_wmi_event_subscription": ["sysmon_20_21_1_CommandLineEventConsumer", "wmighost_sysmon_20_21_1"],
    "win_registry_run_persistence": [
        "evasion_persis_hidden_run_keyvalue_sysmon_13", "sysmon_13_1_persistence_via_winlogon_shell",
        "persistence_SilentProcessExit_ImageHijack_sysmon_13_1",
        "persistence_startup_UserShellStartup_Folder_Changed_sysmon_13",
    ],
}


def _rule_stems(ruleset: RuleSet) -> dict[str, str]:
    return {r.id: Path(r.path.split("#")[0]).stem for r in [*ruleset.rules, *ruleset.correlations]}


def scan_file(path: Path, ruleset: RuleSet, stems: dict[str, str]) -> dict[str, Any]:
    from ..collect.evtx import read_evtx
    from ..normalize import MappingError, map_wazuh

    det = Detector(ruleset, track_flows=False)
    fired: Counter = Counter()
    evidence: dict[str, str] = {}
    records = rejected = 0
    for ref, alert in read_evtx(path):
        records += 1
        try:
            event = map_wazuh(alert, ref).event.to_dict()
        except MappingError:
            rejected += 1
            continue
        for d in det.process(event):
            fired[stems[d["rule_id"]]] += 1
            evidence.setdefault(stems[d["rule_id"]], _why(d))
    for d in det.finish():
        fired[stems[d["rule_id"]]] += 1
        evidence.setdefault(stems[d["rule_id"]], _why(d))
    return {"file": path.name, "folder": path.parent.name, "records": records, "rejected": rejected,
            "fired": dict(fired), "evidence": evidence}


def _why(detection: dict[str, Any]) -> str:
    matched = (detection.get("explanation") or {}).get("matched") or {}
    skip = {"sensor", "details.channel"}
    parts = [f"{k.removeprefix('details.')}={str(v)[:80]}" for k, v in matched.items() if k not in skip][:3]
    return "; ".join(parts)


def run(samples_dir: str | Path = SAMPLES_DIR, out_dir: str | Path = OUT_DIR, *, quiet: bool = False
        ) -> dict[str, Any]:
    samples_dir, out = Path(samples_dir), Path(out_dir)
    files = sorted(samples_dir.rglob("*.evtx"))
    if not files:
        raise FileNotFoundError(f"no .evtx files under {samples_dir}; clone {SOURCE} there first")
    ruleset = RuleSet.load(SIGMA_DIR)
    stems = _rule_stems(ruleset)
    started = time.time()
    scans = []
    for i, f in enumerate(files, 1):
        scans.append(scan_file(f, ruleset, stems))
        if not quiet and i % 50 == 0:
            print(f"  ... {i}/{len(files)} files", flush=True)

    by_name = {s["file"]: s for s in scans}
    target_rows, per_rule = [], []
    targeted: set[tuple[str, str]] = set()
    for stem, fragments in TARGETS.items():
        caught = 0
        for frag in fragments:
            scan = next((s for name, s in by_name.items() if name.startswith(frag)), None)
            if scan is None:
                continue
            targeted.add((scan["file"], stem))
            hit = stem in scan["fired"]
            caught += hit
            target_rows.append({"rule": stem, "file": scan["file"], "folder": scan["folder"], "caught": hit,
                                "detections": scan["fired"].get(stem, 0),
                                "other_rules": ",".join(sorted(k for k in scan["fired"] if k != stem))})
        n = sum(1 for r in target_rows if r["rule"] == stem)
        per_rule.append({"rule": stem, "target_files": n, "caught": caught,
                         "recall": round(caught / n, 3) if n else None})
    other_rows = [{"file": s["file"], "folder": s["folder"], "rule": stem, "detections": n,
                   "first_evidence": s["evidence"].get(stem, "")}
                  for s in scans for stem, n in sorted(s["fired"].items()) if (s["file"], stem) not in targeted]
    summary = {
        "source": SOURCE, "files": len(files), "records": sum(s["records"] for s in scans),
        "rejected": sum(s["rejected"] for s in scans), "files_with_detections": sum(1 for s in scans if s["fired"]),
        "seconds": round(time.time() - started, 1), "per_rule": per_rule,
        "targets_caught": sum(r["caught"] for r in target_rows), "targets": len(target_rows),
        "other_detections": len(other_rows),
    }
    out.mkdir(parents=True, exist_ok=True)
    _csv(out / "targets.csv", target_rows)
    _csv(out / "other_detections.csv", other_rows)
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    _readme(out, summary, target_rows, other_rows)
    return summary


def _csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def _readme(out: Path, summary: dict[str, Any], targets: list[dict], others: list[dict]) -> None:
    lines = [
        "# Windows rules on public attack logs",
        "",
        "Generated by `pandemonium-blue rules evtx`; do not edit by hand.",
        "",
        f"Source: [EVTX-ATTACK-SAMPLES]({SOURCE}) (GPL-3.0), {summary['files']} .evtx files, "
        f"{summary['records']:,} records, each file recorded while one attack technique ran. Every record "
        "goes through the lab path: Wazuh alert shape, Wazuh mapper, Sigma engine.",
        "",
        "A **target** is a sample whose technique a rule is meant to catch (chosen from file names, before "
        "looking at what fired); it is caught when that rule fires anywhere in the file.",
        "",
        "| Rule | Target files | Caught | Recall |",
        "|---|---:|---:|---:|",
    ]
    for r in summary["per_rule"]:
        rec = "" if r["recall"] is None else f"{r['recall']:.2f}"
        lines.append(f"| {r['rule']} | {r['target_files']} | {r['caught']} | {rec} |")
    lines += ["", f"**Total: {summary['targets_caught']} of {summary['targets']} target files caught.**", "",
              "## Target files", "", "| Rule | File | Caught | Other rules that fired |", "|---|---|---|---|"]
    for r in targets:
        lines.append(f"| {r['rule']} | `{r['file']}` | {'yes' if r['caught'] else 'no'} | {r['other_rules']} |")
    lines += ["", "## Detections outside the targets", "",
              "Each line is a rule that fired in a sample made for another technique. Review them by hand: "
              "most are real activity in the recording (a log cleared before the capture, encoded PowerShell "
              "used by the attack, an attacker tool opening LSASS).", "",
              "| File | Rule | Detections | First evidence |", "|---|---|---:|---|"]
    for r in others:
        ev = r["first_evidence"].replace("|", "\\|")
        lines.append(f"| `{r['file']}` | {r['rule']} | {r['detections']} | {ev} |")
    (out / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
