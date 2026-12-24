# CNC 419 GRC presentation outline (5–7 minutes)

Eight slides, about 45 seconds each. Speaker notes are the sentences to say; numbers are from `GRC_Test_Report.md`.

| # | Slide | Content | Speaker notes |
|---|---|---|---|
| 1 | Title | Pandemonium GRC — governance, risk and resilience for the integrated cyber range. CNC 419, team names, date | "GRC is the decision layer: it turns verified Red and Blue evidence into risk, compliance and recovery decisions." |
| 2 | Where GRC sits | SRS five-layer diagram from `GRC_Architecture.md`; Red → findings, Blue → incidents, GRC → assets | "One Python service, SQLite, a dashboard. Red reads our asset profiles; Red and Blue post evidence to us." |
| 3 | Evidence to risk | Trend chart screenshot (20 → 8); the seven methods; "only verified evidence moves risk" | "A proven exploit raises WEB-01 to 20; Blue's containment brings it to 8. Unverified or AI-generated findings are rejected." |
| 4 | Compliance engine | Arabic PDF upload with citations; mapping detail; conflict categories; "GRC never resolves a conflict" | "We ingest unseen Arabic and English regulations, including scans, cite article and page, and answer only from evidence." |
| 5 | Treatment and approval | Optimizer result; separation-of-duties refusal; signed approval | "The knapsack picks the best portfolio within budget. Accepting risk needs a CISO, a reason and a signature, and the requester can't approve." |
| 6 | Resilience | BIA 422 rejection; recovery plans; breach countdown; AAR | "RTO plus WRT must fit inside MTD. The bug from the first review is fixed and covered by 13 tests." |
| 7 | Quality evidence | 53 → 154 tests; benchmark p95 2 ms vs 500 ms; OpenAPI 3.0; fallback and FinOps | "Everything shown is tested. AI is optional: with no model, GRC runs deterministically and reports zero cost." |
| 8 | Limits and next steps | Docker image not yet built, real LLM not measured, PDPL needs legal review, Blue's live service not yet connected | "We say clearly what we could not verify and how to verify it." |

Timing check: rehearse with a stopwatch; cut slide 7's detail first if over 7 minutes.
