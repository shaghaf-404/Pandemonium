# Screenshot checklist

`screenshots/` holds captures made from a running server with synthetic data (used in the report): overview, risk register,
asset validation, BIA 422, Arabic upload, conflict, optimizer, separation-of-duties refusal, approval, breach clocks,
after-action review and audit log. Retake them on the team's demo machine if the layout differs.

Take every screenshot yourself from a running system with synthetic data. Do not edit numbers into images and do
not reuse screenshots from other teams. File names suggested in brackets; store them outside the repository unless
the team decides otherwise.

Set-up: follow "Before the demo" in `GRC_Demo_Script.md` (enforced mode, one finding, one incident, one pending acceptance,
then upload `grc/tests/fixtures/synthetic_arabic_regulation.pdf`). Browser window about 1360 × 900.

| # | Screen | What must be visible | For |
|---|---|---|---|
| 1 | Executive overview [01-overview.png] | KPI tiles, heatmap with one risk, inherent vs residual bars, health pill | Report §Results, slide 3 |
| 2 | Risk assessment, method NIST SP 800-30 [02-risk-trend.png] | Trend 20 → 8 and the calculation breakdown | Report §Risk, slide 3 |
| 3 | BIA form with RTO 90 / WRT 30 / MTD 60 [03-bia-422.png] | Red "Rejected (HTTP 422) … exceeds MTD 60 minutes by 60" | Report §BIA, slide 6 |
| 4 | Regulatory upload result [04-upload-arabic.png] | Processing stages and Arabic citations `المادة … (page …)` | Report §RAG, slide 4 |
| 5 | Grounded answer [05-ask.png] | Claims with citations, or the `insufficient_evidence` state | Report §RAG |
| 6 | Cross-framework mapping, one clause open [06-mapping.png] | Classification, common and missing obligations, scope differences | Report §Mapping |
| 7 | Conflict review, one conflict open [07-conflict.png] | Category, both references, hypothetical label, decision form | Report §Mapping, slide 4 |
| 8 | Treatment optimizer result [08-optimizer.png] | Spent 80 of 100, selected with ROI, rejected with reason | Report §Optimization, slide 5 |
| 9 | CISO approvals, analyst signed in [09-sod-refused.png] | "Separation of duties …" message | Report §Approval, slide 5 |
| 10 | CISO approvals after CISO approval [10-approved.png] | History row with approver and "valid" signature | Report §Approval |
| 11 | Breach notification [11-breach-clock.png] | Live countdown and the legal basis table | Report §Resilience, slide 6 |
| 12 | After-action review [12-aar.png] | MTTD/MTTC/MTTR, lessons, corrective actions with owners | Report §Resilience |
| 13 | Incident timeline [13-timeline.png] | Events from finding to AAR, requirement → control → policy → evidence | Report §Integration |
| 14 | AI FinOps [14-finops.png] | Zero calls with "no LLM configured" (or real calls if a local model was used) | Report §AI |
| 15 | Audit logs [15-audit.png] | Entries with authenticated actors and "hash chain intact" | Report §Approval |
| 16 | Terminal: test run [16-tests.png] | `Ran 154 tests … OK` | Report §Testing, slide 7 |
| 17 | Terminal: benchmark [17-benchmark.png] | JSON with avg, median, p95, max, samples | Report §Testing |
| 19 | Asset form with a blank host name [19-asset-422.png] | Field-level errors | Report §Asset validation |
| 20 | AI governance [20-ai-status.png] | Model status and OCR status | Report §AI |
| 18 | Terminal: `docker compose up` [18-docker.png] | Only if run on a machine with Docker; otherwise leave out and keep the limitation | Report §Deployment |
