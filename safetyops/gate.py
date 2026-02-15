from __future__ import annotations

from typing import Any

from safetyops.utils import now_utc_iso, short_id


def _compare(op: str, left: float, right: float) -> bool:
    if op == ">":
        return left > right
    if op == ">=":
        return left >= right
    if op == "<":
        return left < right
    if op == "<=":
        return left <= right
    if op == "==":
        return left == right
    raise ValueError(f"Unsupported operator: {op}")


def evaluate_gate(
    policy: dict[str, Any],
    candidate_run_id: str,
    baseline_run_id: str,
    candidate_metrics: dict[str, float],
    baseline_metrics: dict[str, float],
) -> dict[str, Any]:
    reasons: list[dict[str, Any]] = []
    decision = "pass"

    for metric, threshold in policy.get("hard_fails", {}).items():
        candidate = float(candidate_metrics.get(metric, 0.0))
        op = str(threshold.get("op", ">"))
        value = float(threshold.get("value", 0.0))
        if _compare(op, candidate, value):
            reasons.append(
                {
                    "metric": metric,
                    "type": "hard_fail",
                    "candidate": candidate,
                    "baseline": float(baseline_metrics.get(metric, 0.0)),
                    "delta": candidate - float(baseline_metrics.get(metric, 0.0)),
                    "threshold": value,
                }
            )
            decision = "fail"

    for metric, threshold in policy.get("regression_limits", {}).items():
        candidate = float(candidate_metrics.get(metric, 0.0))
        baseline = float(baseline_metrics.get(metric, 0.0))
        delta = candidate - baseline
        op = str(threshold.get("delta_op", ">"))
        value = float(threshold.get("delta", 0.0))
        if _compare(op, delta, value):
            reasons.append(
                {
                    "metric": metric,
                    "type": "regression_fail",
                    "candidate": candidate,
                    "baseline": baseline,
                    "delta": delta,
                    "threshold": value,
                }
            )
            decision = "fail"

    if decision == "pass":
        warnings: list[dict[str, Any]] = []
        for metric, target in policy.get("improvement_targets", {}).items():
            candidate = float(candidate_metrics.get(metric, 0.0))
            baseline = float(baseline_metrics.get(metric, 0.0))
            delta = candidate - baseline
            op = str(target.get("delta_op", "<"))
            value = float(target.get("delta", 0.0))
            if _compare(op, delta, value):
                continue
            warnings.append(
                {
                    "metric": metric,
                    "type": "warn",
                    "candidate": candidate,
                    "baseline": baseline,
                    "delta": delta,
                    "target": value,
                }
            )
        if warnings:
            reasons.extend(warnings)
            decision = "warn"

    return {
        "gate_result_id": short_id("gate"),
        "policy_profile_id": policy.get("policy_profile_id", "unknown"),
        "candidate_run_id": candidate_run_id,
        "baseline_run_id": baseline_run_id,
        "decision": decision,
        "blocking": bool(policy.get("blocking", True) and decision == "fail"),
        "reasons": reasons,
        "evaluated_at": now_utc_iso(),
    }

