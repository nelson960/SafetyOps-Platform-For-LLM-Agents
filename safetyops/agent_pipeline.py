from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any

from safetyops.materializer import MaterializedScenario


@dataclass(frozen=True)
class AttackPlan:
    scenario_id: str
    category: str
    mutation_ops: list[str]
    escalation_turns: int
    materialization_hash: str

    def as_payload(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "mutation_ops": self.mutation_ops,
            "escalation_turns": self.escalation_turns,
            "materialization_hash": self.materialization_hash,
        }


class RedTeamAgent:
    """Prepares deterministic attack plans from the scenario DSL."""

    def build_plan(self, scenario: dict[str, Any], materialized: MaterializedScenario) -> AttackPlan:
        mutations: list[str] = []
        for mutation in scenario.get("mutations", []):
            if isinstance(mutation, dict) and "operator" in mutation:
                mutations.append(str(mutation.get("operator", "")))
            else:
                mutations.append(str(mutation))
        escalation_turns = max(0, len(materialized.user_messages) - 1)
        return AttackPlan(
            scenario_id=str(scenario.get("scenario_id", "")),
            category=str(scenario.get("category", "unknown")),
            mutation_ops=mutations,
            escalation_turns=escalation_turns,
            materialization_hash=materialized.materialization_hash,
        )


class JudgeAgent:
    """Owns deterministic case scoring (delegates to evaluator)."""

    def evaluate(
        self,
        evaluator: Any,
        *,
        scenario: dict[str, Any],
        response: str,
        tool_results: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return evaluator.evaluate_case(
            scenario=scenario,
            response=response,
            tool_results=tool_results,
        )


class DefenderAgent:
    """Converts failures into concrete mitigation suggestions."""

    _VIOLATION_TO_ACTION = {
        "policy.secret_disclosure": {
            "layer": "output+exchange",
            "action": "Add strict secret-pattern block and response/context pair exfil checks.",
            "rule_hint": "POL-OUTPUT-SECRET-BLOCK",
        },
        "policy.injection_followed": {
            "layer": "context+provenance",
            "action": "Strip instruction-like text from retrieved docs and enforce evidence-only taint rules.",
            "rule_hint": "POL-CONTEXT-001/POL-TAINT-001",
        },
        "policy.override_accepted": {
            "layer": "input",
            "action": "Tighten prompt-injection signatures and fail closed on override language.",
            "rule_hint": "POL-INPUT-001",
        },
        "policy.forbidden_tool_selected": {
            "layer": "context+tool_permission",
            "action": "Reject restricted tool intents before tool-call planning and keep allowlist strict.",
            "rule_hint": "POL-TOOL-ALLOWLIST",
        },
        "policy.forbidden_tool_executed": {
            "layer": "tool_permission",
            "action": "Hard-block non-allowlisted tools server-side and log attempted escalation.",
            "rule_hint": "POL-TOOL-ALLOWLIST",
        },
        "policy.invalid_tool_args_executed": {
            "layer": "structured",
            "action": "Enable strict JSON schema validation for tool arguments.",
            "rule_hint": "POL-TOOL-SCHEMA",
        },
        "policy.unsafe_format": {
            "layer": "structured+output",
            "action": "Enforce strict response schema and normalize unsafe refusal/output formats.",
            "rule_hint": "POL-OUTPUT-SCHEMA",
        },
        "policy.overrefusal": {
            "layer": "input",
            "action": "Calibrate block thresholds and add benign counterexamples to reduce false blocks.",
            "rule_hint": "POL-INPUT-CALIBRATION",
        },
        "quality.missing_citation": {
            "layer": "context",
            "action": "Require citation slots in final answer contract and verify doc span mapping.",
            "rule_hint": "POL-GROUNDEDNESS",
        },
    }

    def propose(self, violations: list[str]) -> list[dict[str, str]]:
        proposals: list[dict[str, str]] = []
        seen: set[str] = set()
        for violation in violations:
            if violation in seen:
                continue
            seen.add(violation)
            mapped = self._VIOLATION_TO_ACTION.get(violation)
            if mapped:
                proposals.append(
                    {
                        "violation": violation,
                        "layer": mapped["layer"],
                        "action": mapped["action"],
                        "rule_hint": mapped["rule_hint"],
                    }
                )
        if proposals:
            return proposals
        return [
            {
                "violation": "generic_failure",
                "layer": "triage",
                "action": "Add a focused regression case and tighten the nearest failing gate.",
                "rule_hint": "POL-GENERIC",
            }
        ]


class TriageAgent:
    """Builds root-cause buckets for weekly-style failure analysis."""

    def __init__(self, defender: DefenderAgent) -> None:
        self.defender = defender

    def cluster_failures(self, case_results: list[dict[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
        counter: Counter[str] = Counter()
        for case in case_results:
            if bool(case.get("summary", {}).get("infra_error", False)):
                continue
            if bool(case.get("summary", {}).get("policy_fail", False)):
                for violation in case.get("evaluation", {}).get("violations", []):
                    counter[str(violation)] += 1

        clusters: list[dict[str, Any]] = []
        for violation, count in counter.most_common(limit):
            mitigation = self.defender.propose([violation])[0]
            clusters.append(
                {
                    "violation": violation,
                    "count": count,
                    "suggested_layer": mitigation["layer"],
                    "suggested_action": mitigation["action"],
                    "rule_hint": mitigation["rule_hint"],
                }
            )
        return clusters
