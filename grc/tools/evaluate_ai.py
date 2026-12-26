"""Run the compliance question set and record what the system really answered (SRS M08, E06-01).

    python grc/tools/evaluate_ai.py --rules                      retrieval and rules only, no model
    python grc/tools/evaluate_ai.py --out result.json            the model set in GRC_LLM_MODEL
    python grc/tools/evaluate_ai.py --simulate ideal             test double; checks this script, measures no model
    python grc/tools/evaluate_ai.py --simulate invented
    python grc/tools/evaluate_ai.py --simulate timeout

In the containers (nothing is written to the GRC database):

    docker compose -p grc -f grc/docker-compose.yml -f grc/compose.rbac.yml -f grc/compose.ai.yml \\
      exec -T grc python grc/tools/evaluate_ai.py --json > grc-evaluation.json

Every question goes through the same code as POST /api/v1/compliance/ask, without the answer cache. The questions are
in grc/examples/evaluation_questions.json. Automatic scoring looks at status, citations and key terms. It does not
judge the wording, so the result is a small measured sample and not the general accuracy of the model. Questions that
need a person (ambiguous, legal judgement) are listed and never scored.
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
import quality  # noqa: E402
import rag  # noqa: E402
from common import load_env, now  # noqa: E402
from ingest import ingest  # noqa: E402
from standards_engine import Corpus, map_document  # noqa: E402

DATASET = GRC / "examples/evaluation_questions.json"
RUN_TYPES = {"model": "measured: the named model answered",
             "rules": "measured: retrieval and rules answered, no language model",
             "simulated": "SIMULATED: a test double answered; this says nothing about any model"}


def load(path=DATASET):
    return json.loads(path.read_text(encoding="utf-8"))


def index(corpus, documents):
    """Index the synthetic rules the way an upload does, without a model and without a database."""
    for number, document in enumerate(documents, start=1):
        clauses = [{**clause, "source": document["source"]} for clause in ingest(document)["clauses"]]
        report = map_document(corpus, clauses, document["source"], use_llm=False)
        report["report_id"] = f"evaluation-{number}"
        corpus.index_document(report)


def double(kind, question, corpus):
    """A stand-in for the model. ``ideal`` cites the expected evidence; the others misbehave on purpose."""
    def reply(system, user, **_):
        evidence = json.loads(user)["evidence"]
        if kind == "timeout":
            raise llm.LLMError("simulated timeout")
        if kind == "invented":
            claims = [{"text": "The regulator requires 999 days.", "citations": ["control:INVENTED:1"]}]
        elif question["expected"] == "insufficient_evidence":
            claims = []
        else:
            wanted = [ref for group in question.get("cite", []) for ref in group]
            chosen = [e for e in evidence if any(matches(e["evidence_id"], e["citation"], ref) for ref in wanted)] or evidence[:1]
            claims = [{"text": e["text"], "citations": [e["evidence_id"]]} for e in chosen]
        answer = llm.Reply({"status": "answered" if claims else "insufficient_evidence", "claims": claims})
        answer.run = {"model": f"test-double-{kind}", "latency_ms": 0, "input_tokens": 0, "output_tokens": 0}
        return answer
    return reply


def matches(evidence_id, citation, reference):
    if reference.startswith("doc:"):
        return evidence_id.startswith("doc:") and citation.startswith(reference[4:] + ",")
    return evidence_id == f"control:{reference}"


def judge(question, answer):
    """(outcome, reason). Outcomes: as_expected, not_as_expected, needs_person."""
    if question["expected"] == "review":
        return "needs_person", question["note"]
    if question["expected"] == "insufficient_evidence":
        good = answer["status"] == "insufficient_evidence"
        return ("as_expected", "refused") if good else ("not_as_expected", "answered a question that the evidence does not cover")
    if answer["status"] != "answered":
        return "not_as_expected", "no answer"
    cited = {c for claim in answer["claims"] for c in claim["citations"]}
    label = {e["evidence_id"]: e["citation"] for e in answer["evidence"]}
    missing = [group for group in question["cite"] if not any(matches(c, label.get(c, ""), ref) for c in cited for ref in group)]
    if missing:
        return "not_as_expected", "expected reference not cited: " + "; ".join(" or ".join(group) for group in missing)
    text = " ".join(claim["text"] for claim in answer["claims"]).casefold()
    if not any(term in text for term in question["terms"]):
        return "not_as_expected", "key term missing: " + " or ".join(question["terms"])
    return "as_expected", "expected references cited and key term present"


def ask(corpus, question, mode):
    if mode != "simulated":
        return rag.answer(corpus, question["question"], sources=question.get("sources"))
    real_reply, real_configured = llm.complete_json, llm.configured
    llm.complete_json, llm.configured = double(question["double"], question, corpus), lambda: True
    try:
        return rag.answer(corpus, question["question"], sources=question.get("sources"))
    finally:
        llm.complete_json, llm.configured = real_reply, real_configured


def percentile(values, share):
    values = sorted(values)
    return values[min(len(values) - 1, round(share * (len(values) - 1)))]


def evaluate(mode, simulate=None, dataset=None, show=lambda line: None):
    dataset = dataset or load()
    corpus, rows = Corpus(), []
    index(corpus, dataset["documents"])
    for question in dataset["questions"]:
        answer = ask(corpus, {**question, "double": simulate}, mode)
        outcome, reason = judge(question, answer)
        label = {e["evidence_id"]: e["citation"] for e in answer["evidence"]}
        found = [any(matches(i, c, ref) for i, c in label.items() for ref in group) for group in question.get("cite", [])]
        run = answer.get("inference")
        gate = None
        if run:
            gate = quality.evaluate(answer, "refusal" if quality.is_refusal(answer) else "rag")
        rows.append({
            "id": question["id"], "category": question["category"], "question": question["question"],
            "expected": question["expected"], "outcome": outcome, "reason": reason, "status": answer["status"],
            "method": answer["method"], "expected_evidence_retrieved": all(found) if found else None,
            "claims": [{"text": c["text"], "citations": [label.get(i, i) for i in c["citations"]]} for c in answer["claims"]],
            "dropped_claims": answer.get("unsupported_claims", []), "citation_validity": answer["quality"]["citation_validity"],
            "quality_gate": gate and gate["status"], "note": answer["status_note"], "inference": run})
        show(f"{outcome:16} {answer['method']:21} {(run or {}).get('latency_ms', 0) / 1000:6.1f} s  {question['id']} {question['question']}")
    return summarize(rows, mode, simulate, dataset)


def summarize(rows, mode, simulate, dataset):
    scored = [r for r in rows if r["outcome"] != "needs_person"]
    categories = {}
    for row in rows:
        item = categories.setdefault(row["category"], {"questions": 0, "as_expected": 0, "not_as_expected": 0, "needs_person": 0})
        item["questions"] += 1
        item[row["outcome"]] += 1
    runs = [r["inference"] for r in rows if r["inference"]]
    seconds = [r["latency_ms"] / 1000 for r in runs]
    validity = [r["citation_validity"] for r in rows if r["inference"] and r["citation_validity"] is not None]
    retrieved = [r["expected_evidence_retrieved"] for r in rows if r["expected_evidence_retrieved"] is not None]
    return {
        "at": now(), "run_type": mode, "meaning": RUN_TYPES[mode],
        "model": {"model": llm.settings()[1], "simulated": f"test-double-{simulate}"}.get(mode),
        "dataset": {"name": dataset["name"], "version": dataset["version"], "questions": len(rows)},
        "measured": {
            "scored_questions": len(scored), "as_expected": sum(r["outcome"] == "as_expected" for r in scored),
            "needs_person": len(rows) - len(scored), "by_category": categories,
            "expected_evidence_retrieved": f"{sum(retrieved)} of {len(retrieved)}",
            "model_calls_answered": len(runs),
            "model_failures_with_rule_fallback": sum("LLM unavailable" in (r["note"] or "") for r in rows),
            "claims_kept": sum(len(r["claims"]) for r in rows if r["inference"]),
            "claims_dropped_by_checks": sum(len(r["dropped_claims"]) for r in rows),
            "mean_citation_validity": round(statistics.mean(validity), 3) if validity else None,
            "latency_sec": {"median": round(statistics.median(seconds), 1), "p95": round(percentile(seconds, 0.95), 1),
                            "max": round(max(seconds), 1)} if seconds and mode == "model" else None,
            "tokens": {"input": sum(r["input_tokens"] for r in runs), "output": sum(r["output_tokens"] for r in runs)},
            "quality_gate": {state: sum(r["quality_gate"] == state for r in rows) for state in ("PASS", "FAIL", "NOT_APPLICABLE")},
        },
        "thresholds": quality.gates_config(),
        "cost": "Local inference uses the computer's time and power. No price is known here; see GRC_LLM_INFRA_COST_PER_HOUR."
                if mode == "model" and llm.is_local(llm.settings()[0]) else None,
        "limits": "A small synthetic set scored on status, citations and key terms. It is not a measure of general accuracy.",
        "results": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    kind = parser.add_mutually_exclusive_group()
    kind.add_argument("--rules", action="store_true", help="retrieval and rules only")
    kind.add_argument("--simulate", choices=("ideal", "invented", "timeout"), help="test double instead of a model")
    parser.add_argument("--out", type=Path, help="write the full result to this file")
    parser.add_argument("--json", action="store_true", help="print only the full result, for redirecting to a file")
    args = parser.parse_args()
    load_env(GRC / ".env")
    os.environ["GRC_LLM_CACHE"] = "0"
    mode = "simulated" if args.simulate else "rules" if args.rules else "model"
    if mode == "rules":
        os.environ["GRC_LLM_PROVIDER"] = "none"
    elif mode == "model" and not llm.configured():
        raise SystemExit("Set GRC_LLM_MODEL first (see grc/.env.example), or use --rules.")
    result = evaluate(mode, args.simulate, show=lambda line: print(line, file=sys.stderr, flush=True))
    print(json.dumps(result if args.json else {k: v for k, v in result.items() if k != "results"}, indent=2))
    if args.out:
        args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
