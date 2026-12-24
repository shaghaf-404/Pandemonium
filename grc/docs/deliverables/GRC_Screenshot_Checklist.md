# Screenshot checklist

`screenshots/` was captured from a running server with synthetic data on 2026-12-24 (window 940 to 1280 px wide). Retake a
picture only if the screen changes. Never edit numbers into an image.

| File | Page | Must show |
|---|---|---|
| `overview.png` | Executive overview | Tiles, heatmap, inherent and residual bars |
| `upload_english.png` | Regulatory document upload | English PDF accepted, processing stages |
| `mapping.png` | Cross-framework mapping | One clause with several frameworks and reasons |
| `conflict.png` | Conflict review | Category, references, decision form |
| `risk_trend.png`, `risk_register.png` | Risk assessment, Risk register | 20 to 8 after containment |
| `optimizer.png` | Treatment optimizer | 80 of 100 spent, selected and rejected options |
| `bia_422.png` | Business impact analysis | Rejection with HTTP 422 |
| `sla_audit.png` | SLA auditing | Issues, clause with page, comparison with the asset |
| `approval.png` | CISO approvals | Requester, approver, valid signature |
| `breach.png` | Breach notification | Draft notice, not sent |
| `aar.png` | After-action reviews | Response times, lessons, corrective actions |

To take on the demo laptop: `docker compose ps` showing `(healthy)`, the test run (`Ran 174 tests ... OK`) and, if Ollama is
installed, the AI governance page with the model online.
