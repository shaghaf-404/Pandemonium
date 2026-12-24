# GRC demo script (about 4 minutes)

All data is synthetic. Run from the repository root.

## Before the demo (not timed)

```powershell
Remove-Item -Recurse -Force grc\var -ErrorAction SilentlyContinue
python grc\tools\make_users.py grc\var\users.json ciso-01:ciso analyst-01:risk_owner:WEB-01
# note both tokens
python grc\server.py --db grc\var\grc.sqlite3 --users grc\var\users.json
```

In a second terminal, load one verified finding and its Blue incident, and request a risk acceptance as the analyst
(replace `<ANALYST_TOKEN>` with the printed token):

```powershell
$B = "http://127.0.0.1:8765/api/v1"
Invoke-RestMethod "$B/findings"  -Method Post -ContentType "application/json" -InFile grc\examples\finding.json
Invoke-RestMethod "$B/incidents" -Method Post -ContentType "application/json" -InFile grc\examples\incident.json
$t = Get-Content grc\examples\treatment.json | ConvertFrom-Json
$t.treatment_id = "trt-0043"; $t.decision = "accept"; $t.action = "none"; $t.parameters = @{}
$t.provenance = "human_approved"; $t.rationale = "Synthetic: residual risk 8 is within appetite until the Q1 fix."
Invoke-RestMethod "$B/treatments" -Method Post -ContentType "application/json" -Headers @{Authorization = "Bearer <ANALYST_TOKEN>"} -Body ($t | ConvertTo-Json -Depth 5)
# expect: workflow_state PENDING_CISO_APPROVAL
$m = Get-Content grc\examples\compliance_map.json -Raw | ConvertFrom-Json; $m | Add-Member synthetic $true
Invoke-RestMethod "$B/compliance/map" -Method Post -ContentType "application/json" -Body ($m | ConvertTo-Json -Depth 5)
```

Open <http://127.0.0.1:8765/> in a browser. Keep `grc\tests\fixtures\synthetic_regulation_en.pdf` ready to upload.

## Script

| Time | Screen | Say and do |
|---|---|---|
| 0:00 | Executive overview | "GRC turns Red's verified findings and Blue's incidents into risk, compliance and recovery decisions. Everything here comes from the API." Point at the heatmap, inherent vs residual bars and health pill (AI not configured: rules and retrieval). |
| 0:30 | Risk assessment | Pick WEB-01 and the run. "Risk rose to 20 when Red proved the exploit and fell to 8 after Blue contained it." Switch method to NIST SP 800-30, then EBIOS: "Same evidence, transparent parameters for each method." |
| 1:00 | Business impact analysis | Enter RTO 90, WRT 30, MTD 60, RPO 10 and press *Validate*. "This used to be saved. Now it is rejected with HTTP 422." |
| 1:15 | SLA auditing | Upload `grc\examples\vendor_sla.pdf` for WEB-01. "Eleven issues, each with the clause and page. The supplier promises 4 hours; WEB-01 needs 30 minutes." |
| 1:45 | Regulatory document upload | Upload the English PDF, title "Synthetic Data Protection Regulation". Show stages, citations like `Article 1 (page 1)`, and the mappings. Ask "How long must audit logs be retained?" → answer with citations, or `insufficient_evidence` if the evidence is weak. |
| 2:20 | Conflict review | Choose the fictional "Synthetic Financial Services Cyber Directive" report. Open the 30-day deletion vs PCI DSS 10.5.1 case: category *different scope*, both references, label "hypothetical". "GRC never resolves a conflict. The reviewer records a decision and a reason." Record *escalated to legal*. |
| 2:45 | Treatment optimizer | Press *Optimize*. "Exact knapsack: 80 of 100 spent on the WAF, MFA and FTP decommissioning; insurance is rejected because the WAF is the better alternative for the same risk." |
| 3:05 | CISO approvals | Sign in with the analyst token and open the pending acceptance trt-0043. Try *Approve* → refused: "Separation of duties: analyst-01 requested this treatment and cannot also decide it." Sign in with the CISO token, write a reason, *Approve* → APPROVED; the history shows the approver and a valid signature. |
| 3:35 | Breach notification | 72-hour clocks for GDPR and PDPL and the draft notice. The sample incident is dated 5 December, so its clock shows overdue. "Nothing is sent automatically; the DPO approves first." |
| 3:50 | Audit logs | "Every action, every actor, hash-chained. The chain is intact." Close. |

## If something fails

- No data on the overview: the finding or incident POST failed; check the terminal output.
- Upload returns `no_text`: Tesseract is missing; use `synthetic_circular_en.pdf` instead.
- "Not authorized": wrong token for that action; that is the RBAC working.

## Optional checks if asked (not in the 4 minutes)

- *Asset inventory*: clear the host name and press *Save asset* → field-level errors, nothing saved.
- *Threat modeling* with AI on (needs Ollama; about 80 seconds without a GPU, so run it before the demo).
- *AI governance*: model status and document-processing (OCR) status.
- <http://127.0.0.1:8765/api/v1/diagnostics> for OCR languages and versions.
