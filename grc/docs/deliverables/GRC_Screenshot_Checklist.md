# Screenshot checklist

`screenshots/` was captured from a running server with synthetic data on 2026-12-24 (window 940 to 1280 px wide); `mapping.png` and
`conflict.png` were taken again on 2026-12-26 with the final version. Retake a
picture only if the screen changes. Never edit numbers into an image.

| File | Page | Must show |
|---|---|---|
| `overview.png` | Executive overview | Tiles, heatmap, inherent and residual bars |
| `upload_english.png` | Regulatory document upload | English PDF accepted, processing stages |
| `mapping.png` | Cross-framework mapping | One clause with several frameworks and reasons |
| `conflict.png` | Conflict review | Category *regulatory tension*, both quoted references, decision form |
| `incident.png` | Incident details | Blue's explanation, times and containment |
| `risk_trend.png`, `risk_register.png` | Risk assessment, Risk register | 20 to 8 after containment |
| `optimizer.png` | Treatment optimizer | 80 of 100 spent, selected and rejected options |
| `bia_422.png` | Business impact analysis | Rejection with HTTP 422 |
| `sla_audit.png` | SLA auditing | Issues, clause with page, comparison with the asset |
| `approval.png` | CISO approvals | Requester, approver, valid signature |
| `breach.png` | Breach notification | Draft notice, not sent |
| `aar.png` | After-action reviews | Response times, supplier SLA, why Blue detected it, corrective actions |

To take on the demo laptop: `docker compose ps` showing `(healthy)`, the test run (`Ran 408 tests ... OK`) and, if Ollama is
installed, the AI governance page with the model online.

Captured in EVE-NG on 2026-12-26, in `../eve-ng/screenshots/` (explained in `../eve-ng/README.md`):

| File | Must show |
|---|---|
| `eve_topology_running.png` | The lab with five running nodes |
| `eve_core_sw_grc_200_and_8080_blocked.png` | GRC answers 200 on port 8765; port 8080 times out |
| `eve_fw_ctrl_rules.png`, `eve_fw_ctrl_config.png` | Control firewall rules, counters and configuration |
| `eve_ctrl_grc_to_docker.png`, `eve_ctrl_grc_nat_config.png` | The GRC router reaches Docker; its address translation |
| `eve_jump_01_ping.png`, `eve_core_sw_vlans.png`, `eve_ws_02_isolated.png` | Management ping, VLANs, no route from WS-02 without FW-CORE |
