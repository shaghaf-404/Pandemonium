"""Exact budget selection for small governance portfolios."""


STRATEGIES = ("mitigate", "transfer", "avoid", "accept")


def select_treatments(options, budget, risk_scores=None):
    """Exact 0/1 knapsack over treatment options.

    Options that share a risk_id are mutually exclusive alternatives. When
    risk_scores gives a risk's current score, an option's reduction is capped at
    that score so risk reduction is never counted twice or beyond zero.
    """
    risk_scores = risk_scores or {}
    if not isinstance(risk_scores, dict) or any(type(v) is not int or v < 0 for v in risk_scores.values()):
        raise ValueError("risk_scores must map risk_id to a nonnegative integer score")
    if type(budget) is not int or not 0 <= budget <= 100_000:
        raise ValueError("budget must be an integer from 0 to 100000")
    if not isinstance(options, list) or len(options) > 100:
        raise ValueError("options must be a list of at most 100 items")

    groups = {}
    ids = set()
    for option in options:
        if not isinstance(option, dict):
            raise ValueError("Each treatment option must be an object")
        key = option.get("option_id")
        risk = option.get("risk_id")
        cost = option.get("cost")
        reduction = option.get("expected_risk_reduction")
        if not isinstance(key, str) or not key.strip() or key in ids:
            raise ValueError("option_id must be nonempty and unique")
        if risk is not None and (not isinstance(risk, str) or not risk.strip()):
            raise ValueError("risk_id must be a nonempty string")
        for field, value in (("cost", cost), ("expected_risk_reduction", reduction)):
            if type(value) is not int or value < 0:
                raise ValueError(f"{field} must be a nonnegative integer")
        strategy = option.get("strategy", "mitigate")
        if strategy not in STRATEGIES:
            raise ValueError("strategy must be mitigate, transfer, avoid or accept")
        ids.add(key)
        if risk in risk_scores:
            reduction = min(reduction, risk_scores[risk])
        groups.setdefault((risk is None, risk or key), []).append((key, cost, reduction))

    # Equal risk IDs represent mutually exclusive alternatives.
    states = {0: (0, ())}
    for group in groups.values():
        updated = states.copy()
        for spent, (reduced, selected) in states.items():
            for key, cost, reduction in group:
                total = spent + cost
                if total > budget:
                    continue
                candidate = (reduced + reduction, tuple(sorted((*selected, key))))
                current = updated.get(total)
                if current is None or (-candidate[0], candidate[1]) < (-current[0], current[1]):
                    updated[total] = candidate

        # Discard dominated states. A cheaper state with the same benefit always wins.
        best_so_far = -1
        states = {}
        for cost, result in sorted(updated.items()):
            if result[0] > best_so_far:
                states[cost] = result
                best_so_far = result[0]

    cost, (reduction, selected) = min(states.items(), key=lambda item: (-item[1][0], item[0]))
    by_id = {o["option_id"]: o for o in options}
    effective = {key: r for group in groups.values() for key, _, r in group}
    chosen_risks = {by_id[k].get("risk_id") for k in selected if by_id[k].get("risk_id")}

    def roi(key):
        c = by_id[key]["cost"]
        return round(effective[key] / c, 4) if c else None

    rejected = []
    for option in options:
        key = option["option_id"]
        if key in selected:
            continue
        if option["cost"] > budget:
            reason = f"costs {option['cost']}, more than the whole budget of {budget}"
        elif option.get("risk_id") in chosen_risks:
            winner = next(k for k in selected if by_id[k].get("risk_id") == option.get("risk_id"))
            reason = f"alternative for {option['risk_id']}; {winner} gives the better portfolio"
        elif effective[key] == 0:
            reason = "no risk reduction (after capping at the risk's current score)"
        else:
            reason = f"does not fit with the selected set: remaining budget is {budget - cost}"
        rejected.append({"option_id": key, "cost": option["cost"], "expected_risk_reduction": effective[key],
                         "roi": roi(key), "reason": reason})
    before = sum(risk_scores.values()) if risk_scores else None
    capped = [k for k in effective if risk_scores and by_id[k].get("risk_id") in risk_scores
              and effective[k] < by_id[k]["expected_risk_reduction"]]
    return {
        "budget": budget,
        "selected_option_ids": list(selected),
        "total_cost": cost,
        "remaining_budget": budget - cost,
        "budget_utilization_percent": round(100 * cost / budget, 1) if budget else 0.0,
        "expected_risk_reduction": reduction,
        "selected": [{"option_id": k, "risk_id": by_id[k].get("risk_id"), "strategy": by_id[k].get("strategy", "mitigate"),
                      "cost": by_id[k]["cost"], "expected_risk_reduction": effective[k], "roi": roi(k)} for k in selected],
        "rejected": rejected,
        "residual_risk": None if before is None else {"before": before, "after": before - reduction,
                                                     "reduction_percent": round(100 * reduction / before, 1) if before else 0.0},
        "capped_options": capped,
        "explanation": (f"Exact 0/1 knapsack (dynamic programming) over {len(options)} options and a budget of {budget}: "
                        f"the selected set gives the largest total risk reduction ({reduction}) that fits; ties go to the "
                        "cheaper set. Options for the same risk are alternatives, so a risk is reduced at most once."
                        + (f" Reductions were capped at each risk's current score for: {', '.join(capped)}." if capped else "")),
        "method": "deterministic",
    }
