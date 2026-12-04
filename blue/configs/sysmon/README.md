# Sysmon

Windows hosts (DC-01, WS-01, WS-02) run Sysmon with the
[SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config),
as the master plan says. The config is not copied into this repo: pin the
commit you install in `lab/eve-ng/configs/` so every rebuild uses the same
one, and record it here.

| Item | Value |
|------|-------|
| Sysmon | latest from Microsoft Sysinternals at install time; record the version |
| Config | `sysmonconfig-export.xml` from SwiftOnSecurity, commit: _fill in at install_ |

Install steps are in `docs/eve-ng-telemetry.md`. Wazuh picks the events up
from the `Microsoft-Windows-Sysmon/Operational` channel through the
`lab-windows-dc` and `lab-windows-ws` agent groups, and the stock Wazuh
Sysmon rules (61600 range) fire on them.
