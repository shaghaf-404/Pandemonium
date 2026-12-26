# Lab start and test scripts

These scripts started and tested Blue's EVE-NG lab on 25 and 26 December 2026. They were written for Kareem's laptop.
They are here to show how the results were made. They are not a setup for another PC: read a script before you run it.

## Set the paths first

The private paths were taken out. A script stops with a message if a value it needs is missing.

| Variable | What it is |
|---|---|
| `LAB_DIR` | Folder with `eve.sh`, `fw.sh`, `lab_cfg` and `lab_kh` |
| `EVE_HOST`, `EVE_KEY`, `EVE_KNOWN_HOSTS` | Address of the EVE host, SSH key file, known hosts file |
| `PRIV_DIR` | Private folder outside the repo, for backups, databases and the SOAR folders |
| `OUT_DIR` | Folder for results |
| `BLUE_DIR` | The `blue` folder of the code to use |
| `PY` | Python with Blue installed |
| `APP_DIR`, `RULES`, `CASES_PY` | Used only by `app01.sh`, `eve_wazuh_rules.sh` and `dc_quiet.sh` |

Some values are still those of this one lab: the 10.10.x.x addresses, the lab folder names under `/opt/unetlab/tmp`,
the node number of DC-01, and the date in `dc_quiet.sh`.

## lab-start

| File | What it does |
|---|---|
| `eve-film/eve.sh` | Runs one command on the EVE host over SSH. The other scripts use it |
| `eve-film/up.sh` | On the EVE host: address and routes of the SOC network |
| `eve-film/nodes_down.sh` | Shuts down the lab machines. EVE stays on |
| `eve-film/eve_down.sh` | Shuts down the lab machines, the containers and EVE |
| `eve_kit.sh` | Compares, installs or takes back Blue's container files on the EVE host |
| `eve_wazuh_rules.sh` | Installs or takes back Blue's Wazuh rules |
| `eve_space.sh` | **`yes` moves files** from EVE to the PC: copy, compare checksums, then delete on EVE |
| `fw_edge.sh` | Gateway, two routes and a syslog rule for the FortiGate link. **`put` changes FW-CORE**. Run `backup` first; `undo` puts the old settings back |
| `ctrl_blue_guard.vy` | VyOS firewall rules that close CTRL-BLUE on eth1 |
| `run1901.sh` | Starts GRC, the SOAR console and the watcher for run-1901 |
| `run-dc5.sh` | The same with its own SOAR folder and port. Its default run id is still run-1902 |
| `app01.sh`, `app01/compose.yml` | Loads, starts, tests and stops APP-01's containers |

**APP-01's compose file starts apps that are vulnerable on purpose. Use it only in an isolated lab.**

## lab-tests

| File | What it does |
|---|---|
| `step1-prepare.ps1` | DC-01: clock, evaluation period, computer name, restart |
| `step2-domain.ps1` | DC-01: new test domain `pandemonium.lab`, restart |
| `step3-logging.ps1` | DC-01: audit policy, Sysmon, check of the Wazuh agent |
| `step4-tests.ps1` | DC-01: single harmless test actions |
| `step5-chain.ps1` | DC-01: one harmless chain in the order of a real attack |
| `ws01_linux_tests.sh` | WS-01: harmless Linux test actions, removed at the end |
| `check3_auditd.sh` | WS-01: loads new audit rules for a test, then the installed ones again |
| `admin_path.sh` | An administrator's sign-in to WS-01 through CTRL-BLUE and CORE-SW |
| `dc_quiet.sh` | Counts what Blue makes of DC-01's alerts from a quiet period. Reads only |
| `sysmonconfig-export.xml` | Sysmon settings for step 3 |

**Steps 4 and 5 make temporary test accounts on DC-01** (`pandemo-user` and `pandemo-svc`). `pandemo-user` is in Domain
Admins for a moment, while it is disabled. Both scripts remove the accounts at the end and print what is left.

`sysmonconfig-export.xml` is [SwiftOnSecurity's sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config), used
unchanged under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Its author and license are at the top of the file.

## wazuh-e2e and wazuh-ad-rules

Both send Windows events to a real Wazuh manager in a throwaway container.

| File | What it does |
|---|---|
| `wazuh-e2e/make_samples.py` | Turns public `.evtx` samples into raw events |
| `wazuh-e2e/score.py` | Counts what Blue's rules catch in Wazuh's alerts |
| `wazuh-ad-rules/make_events.py` | Makes DCSync and AS-REP test events: one from a public sample, the others made up |
| `wazuh-ad-rules/blue_check.py` | Lists the Blue rules that fire on each alert |
| `run.sh`, `send.py` in both | Start Wazuh in the container and send the events |

## Not included

- `fw.sh`, which runs a command on FW-CORE, the SSH files `lab_cfg`, `lab_kh` and `eve_kh`, and all keys
- `mon.py`, `cases.py`, `run_blue.py` and the SOAR folders with their settings and accounts
- `1.cmd` to `5.cmd`, which only started the steps on DC-01, and `Sysmon64.exe` (from Microsoft)
- APP-01's image file, the `.evtx` samples, and the event, target and rule files the Wazuh tests read
