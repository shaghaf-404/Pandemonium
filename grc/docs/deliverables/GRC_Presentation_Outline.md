# CNC 419 GRC presentation outline (5–7 minutes)

Eight slides, about 45 seconds each. Speaker notes are the sentences to say; numbers are from `GRC_Test_Report.md`.

| # | Slide | Content | Speaker notes |
|---|---|---|---|
| 1 | Title | Pandemonium GRC — governance, risk and resilience for the integrated cyber range. CNC 419, team names, date | "GRC is the decision layer: it turns verified Red and Blue evidence into risk, compliance and recovery decisions." |
| 2 | Where GRC sits | SRS five-layer diagram from `GRC_Architecture.md`; Red → findings, Blue → incidents, GRC → assets | "One Python service, SQLite, a dashboard. Red reads our asset profiles; Red and Blue post evidence to us, each with its own service identity." |
| 3 | Evidence to risk | Trend chart screenshot (8 → 20 → 8); Blue's explanation of the alert; the seven methods; "only verified evidence moves risk" | "A proven exploit raises WEB-01 to 20; Blue's containment brings it to 8. We show why Blue raised the alert, but that text cannot change the score. Unverified or AI-generated findings are rejected." |
| 4 | Compliance engine | English PDF upload with citations; mapping detail; conflict categories; "GRC never resolves a conflict" | "We ingest unseen regulations, including scans, cite article and page, and answer only from evidence." |
| 5 | Treatment and approval | Optimizer result; separation-of-duties refusal; signed approval | "The knapsack picks the best portfolio within budget. Accepting risk needs a CISO, a reason and a signature, and the requester can't approve." |
| 6 | Resilience | BIA 422 rejection; supplier SLA PDF with 11 issues; breach draft; AAR | "RTO plus WRT must fit inside MTD. We upload a supplier contract and GRC shows, clause by clause, why its 4-hour promise cannot protect an asset that needs 30 minutes." |
| 7 | Quality evidence | 53 to 406 tests; p95 2.1 ms against 500 ms; 38 questions to the current local model | "Everything shown is tested. AI is optional: the small local model did as expected on 27 of 29 scored questions. Our checks drop claims without valid evidence, and a person reviews the rest." |
| 8 | Limits and next steps | Summaries of selected controls, two small models tried, PDPL needs legal review, Blue's SOC and the team VPN not yet run against GRC | "We say clearly what we did not verify and how to verify it." |

Timing check: rehearse with a stopwatch; cut slide 7's detail first if over 7 minutes.
