"""Exact budget selection for small governance portfolios."""


def select_treatments(options, budget):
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
        ids.add(key)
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
    return {
        "budget": budget,
        "selected_option_ids": list(selected),
        "total_cost": cost,
        "remaining_budget": budget - cost,
        "expected_risk_reduction": reduction,
    }
