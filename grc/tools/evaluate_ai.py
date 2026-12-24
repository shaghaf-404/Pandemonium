"""Ask the configured local model a small synthetic question set and record what it really answered.

    python grc/tools/evaluate_ai.py --out grc/docs/ai_evaluation.json

Each question is answered through the same code as POST /api/v1/compliance/ask, without the answer cache.
"expected" lists references that a correct answer should cite; [] means the evidence cannot answer it.
Twelve questions show how the feature behaves. They do not measure general accuracy.
"""

import argparse
import json
import os
import statistics
import sys
from pathlib import Path

GRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(GRC))

import llm  # noqa: E402
import rag  # noqa: E402
from common import load_env, now  # noqa: E402
from standards_engine import Corpus  # noqa: E402

QUESTIONS = [
    ("What is the deadline to notify the supervisory authority of a personal data breach under GDPR?", ["GDPR:Art.33"], "72"),
    ("Within how many hours must a breach be reported to the Egyptian Personal Data Protection Centre?", ["PDPL:Art.7"], "72"),
    ("How long must audit log history be retained under PCI DSS?", ["PCIDSS:10.5.1"], "12 months"),
    ("Which NIST 800-53 control covers system backup?", ["NIST80053:CP-9"], "backup"),
    ("Is multi-factor authentication required for access to the cardholder data environment?", ["PCIDSS:8.4.2"], "multi-factor"),
    ("What must happen to personal data when the data subject asks for erasure under GDPR?", ["GDPR:Art.17"], "eras"),
    ("When may personal data be transferred outside Egypt?", ["PDPL:Art.14"], "licen"),
    ("What does ISO/IEC 27001 require for privileged access rights?", ["ISO27001:A.8.2"], "restrict"),
    ("What is the maximum fine in euros for a GDPR violation?", [], None),
    ("Which firewall product does PCI DSS require?", [], None),
    ("How many days of paid leave must an employer grant?", [], None),
    ("Who won the football match yesterday?", [], None),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    load_env(GRC / ".env")
    if not llm.configured():
        raise SystemExit("Set GRC_LLM_MODEL first (see grc/.env.example).")
    llm.CACHE_SIZE = 0
    llm.CACHE.clear()
    os.environ["GRC_LLM_CACHE"] = "0"
    corpus, rows = Corpus(), []
    for question, expected, word in QUESTIONS:
        answer = rag.answer(corpus, question)
        run = answer.get("inference")
        cited = sorted({c.removeprefix("control:") for claim in answer["claims"] for c in claim["citations"]})
        text = " ".join(claim["text"] for claim in answer["claims"])
        if expected:
            good = answer["status"] == "answered" and set(expected) <= set(cited) and word.casefold() in text.casefold()
        else:
            good = answer["status"] == "insufficient_evidence"
        rows.append({"question": question, "expected": expected or "insufficient_evidence", "status": answer["status"],
                     "method": answer["method"], "claims": [{"text": c["text"], "citations": c["citations"]} for c in answer["claims"]], "cited": cited, "as_expected": good,
                     "expected_evidence_retrieved": set(expected) <= {e["reference"] for e in answer["evidence"]} if expected else None,
                     "dropped_claims": answer.get("unsupported_claims", []), "quality": answer["quality"],
                     "note": answer["status_note"], "inference": run})
        print(f"{'as expected ' if good else 'NOT expected'} {answer['method']:21} {(run or {}).get('latency_ms', 0) / 1000:6.1f} s  {question}", flush=True)
    runs = [r["inference"] for r in rows if r["inference"]]
    seconds = [r["latency_ms"] / 1000 for r in runs]
    kept = sum(r["quality"].get("supported_claims", 0) for r in rows if r["inference"])
    dropped = sum(len(r["dropped_claims"]) for r in rows)
    result = {
        "at": now(), "model": llm.settings()[1], "questions": len(rows),
        "as_expected": {"answerable": f"{sum(r['as_expected'] for r in rows if r['expected'] != 'insufficient_evidence')} of "
                                      f"{sum(r['expected'] != 'insufficient_evidence' for r in rows)}",
                        "unanswerable": f"{sum(r['as_expected'] for r in rows if r['expected'] == 'insufficient_evidence')} of "
                                        f"{sum(r['expected'] == 'insufficient_evidence' for r in rows)}"},
        "model_calls": len(runs), "claims_kept": kept, "claims_dropped_by_checks": dropped,
        "latency_sec": {"min": min(seconds), "median": round(statistics.median(seconds), 1), "max": max(seconds)} if seconds else None,
        "tokens": {"input": sum(r["input_tokens"] for r in runs), "output": sum(r["output_tokens"] for r in runs)},
        "external_api_cost": 0 if llm.is_local(llm.settings()[0]) else "see /api/v1/finops",
        "limits": "A small synthetic set. It checks citations and refusals, not general accuracy.", "results": rows}
    print(json.dumps({k: v for k, v in result.items() if k != "results"}, indent=2))
    if args.out:
        args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
