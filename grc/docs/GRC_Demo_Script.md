# GRC demo script (5 to 7 minutes)

All data is synthetic. The finding and incident are sample files sent with the Red and Blue service tokens; say so, because no live Red or Blue
system is connected. For the submitted demonstration use Docker (`grc/setup-demo.sh`); this script is the quick rehearsal without Docker.
The demonstration has its own folder, `grc\var\demo\`, with its own database and users. It never
touches the normal database `grc\var\grc.sqlite3` or the file `grc\var\users.json`, and no step deletes anything.
Run every command from the repository root in PowerShell, with the virtual environment active.

## 1. Before the demo (not timed)

Rehearse. This runs the whole sequence below against a temporary database and must end with "The demonstration works.":

```powershell
python grc\tools\demo.py check
```

Terminal 1, start GRC. Each start makes a new, empty demonstration database; the users and their tokens are created only once:

```powershell
python grc\tools\demo.py serve
```

Add `--resume` to continue with the newest demonstration database.

Terminal 2, load one Red finding, one Blue incident, one risk acceptance waiting for the CISO and one fictional directive:

```powershell
python grc\tools\demo.py load
$T = Get-Content grc\var\demo\tokens.json -Raw | ConvertFrom-Json
$T   # copy a token from here into the dashboard's "Bearer token" box
```

Open <http://127.0.0.1:8765/>. With AI, start Ollama first and ask one question once, because the first answer also loads the
model. An unchanged question is then answered at once, and the page says that it reuses an earlier answer.

## 2. Who does what

| User | Role | Used for |
|---|---|---|
| `compliance-01` | Compliance officer | Regulation upload, SLA upload, conflict review |
| `owner-01` | Risk owner of WEB-01 | Requests the risk acceptance; is refused uploads and self-approval |
| `ciso-01` | CISO | Approves the acceptance with a signed reason |
| `auditor-01` | Auditor | Reads the audit log |
| `admin-01` | Administrator | Maintains assets |
| `svc-red`, `svc-blue` | Service identities | Send the sample finding and incident; they cannot do anything else |

To change the user, press *Sign out*, paste the other token and press *Sign in*.

## 3. Script

| Time | User | Screen | Say and do |
|---|---|---|---|
| 0:00 | none | Executive overview | "GRC turns Red's verified findings and Blue's incidents into risk, compliance and recovery decisions." Point at the heatmap and the bars. |
| 0:25 | none | Risk assessment, WEB-01 | "Risk rose from 8 to 20 when Red proved the exploit. Residual risk fell to 8 after Blue contained it." Change the method to NIST SP 800-30. |
| 0:55 | none | Incident details | "Blue explains why it raised the alert: 40 object IDs in 30 seconds. We show the explanation, but it cannot change the score or approve anything." |
| 1:20 | none | Business impact analysis | Enter RTO 90, WRT 30, MTD 60, RPO 10 and press *Validate*: rejected with HTTP 422. |
| 1:35 | `owner-01` | Regulatory document upload | Upload `grc\tests\fixtures\synthetic_regulation_en.pdf` with the title "Synthetic Data Protection Regulation": *Not authorized*. "A risk owner may not add regulations." |
| 1:50 | `compliance-01` | Regulatory document upload | Upload the same file: accepted. Show the article and page references and the mappings. |
| 2:20 | `compliance-01` | Conflict review | Open the fictional "Synthetic Financial Services Cyber Directive". Show one conflict with both references, record *escalated to legal* with a reason. "GRC never decides a legal conflict." |
| 2:50 | `compliance-01` | SLA auditing | Upload `grc\examples\vendor_sla.pdf` for WEB-01. "Eleven issues, each with its clause and page. The supplier promises 4 hours; WEB-01 needs 30 minutes." |
| 3:20 | `compliance-01` | Treatment optimizer | Press *Optimize*. "Exact knapsack: 80 of 100 spent. Insurance loses because the firewall is better for the same risk." |
| 3:45 | `owner-01` | CISO approvals | Open `trt-0043`, write a reason and press *Approve*: refused by separation of duties, because `owner-01` requested it. |
| 4:05 | `ciso-01` | CISO approvals | Write a reason and press *Approve*: APPROVED, with name, time and a valid signature. |
| 4:25 | `ciso-01` | Breach notification | Two 72-hour clocks and draft notices. "Nothing is sent. A person approves first." |
| 4:45 | `ciso-01` | Incident timeline | Finding, detection with its reason, containment, risk update and approval in one list. |
| 5:05 | `ciso-01` | After-action reviews | Response times against the exercise targets, and separately the supplier's contract. |
| 5:30 | `auditor-01` | Audit logs | "Every action and actor, chained by hashes. The chain is intact." |

With AI and time left: *Regulatory document upload*, ask "What is the deadline to notify the authority of a personal data
breach?" and show the cited answer, the model and the time.

## 4. The same steps through the API

Every protected request sends the token of the right user.

```powershell
$B = "http://127.0.0.1:8765/api/v1"
$T = Get-Content grc\var\demo\tokens.json -Raw | ConvertFrom-Json
$Compliance = @{ Authorization = "Bearer " + $T.'compliance-01' }
$Owner      = @{ Authorization = "Bearer " + $T.'owner-01' }
$Ciso       = @{ Authorization = "Bearer " + $T.'ciso-01' }
$Auditor    = @{ Authorization = "Bearer " + $T.'auditor-01' }
$Json = "application/json"

# SLA upload: refused for the risk owner (403), accepted for the compliance officer (201)
$pdf = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path grc\examples\vendor_sla.pdf)))
$sla = @{ asset_id = "WEB-01"; source = "Northwind Hosting SLA"; synthetic = $true; pdf_base64 = $pdf } | ConvertTo-Json
try { Invoke-RestMethod "$B/sla/audit" -Method Post -ContentType $Json -Headers $Owner -Body $sla } catch { "Refused: $($_.Exception.Message)" }
(Invoke-RestMethod "$B/sla/audit" -Method Post -ContentType $Json -Headers $Compliance -Body $sla).summary

# Regulation upload by the compliance officer
$pdf = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path grc\tests\fixtures\synthetic_regulation_en.pdf)))
$reg = @{ source = "Synthetic Data Protection Regulation"; synthetic = $true; pdf_base64 = $pdf } | ConvertTo-Json
(Invoke-RestMethod "$B/compliance/map" -Method Post -ContentType $Json -Headers $Compliance -Body $reg).summary

# Conflict review
$report = Invoke-RestMethod "$B/compliance/reports" | ForEach-Object { $_ } | Where-Object { $_.source -like "*Cyber Directive*" } | Select-Object -First 1
$full = Invoke-RestMethod "$B/compliance/reports?report_id=$($report.report_id)"
$review = @{ report_id = $report.report_id; conflict_id = $full.conflicts[0].conflict_id; decision = "escalated_to_legal"; rationale = "Two retention duties overlap." } | ConvertTo-Json
Invoke-RestMethod "$B/compliance/conflicts/review" -Method Post -ContentType $Json -Headers $Compliance -Body $review

# Separation of duties: the requester is refused (403), the CISO approves (201)
$t = (Invoke-RestMethod "$B/treatments?exercise_run_id=run-0042" -Headers $Ciso | ForEach-Object { $_ } | Where-Object treatment_id -eq "trt-0043").current
$t.status = "approved"
$t | Add-Member approval_reason "Accepted until the planned fix." -Force
$body = $t | ConvertTo-Json -Depth 5
try { Invoke-RestMethod "$B/treatments" -Method Post -ContentType $Json -Headers $Owner -Body $body } catch { "Refused: $($_.Exception.Message)" }
Invoke-RestMethod "$B/treatments" -Method Post -ContentType $Json -Headers $Ciso -Body $body

# Audit history
$log = Invoke-RestMethod "$B/audit-log" -Headers $Auditor
"Chain valid: $($log.chain_valid), entries: $($log.entries.Count)"
```

## 5. If something fails

- *Not authorized*: check the user in section 2. That is the access control working.
- The overview is empty: run `python grc\tools\demo.py load` and read its output.
- Scanned PDF returns `no_text`: Tesseract is missing; use the file named above, which has a text layer.
- AI does not answer: the page says why, and every other result still works.

Stop GRC with Ctrl+C in terminal 1. The demonstration data stays in `grc\var\demo\`.

## 6. Recorded video (3 to 5 minutes)

The recorded video is a separate deliverable (handout section 6B) and may use sample Red and Blue records. Its narration, recording guide, preparation checklist and
rubric table are kept outside the repository by Alsafy Hamed Nagy, who records it. The live presentation in this file takes 5 to 7 minutes and must run GRC live, connected to
Red and Blue. Do not play the video in its place.
