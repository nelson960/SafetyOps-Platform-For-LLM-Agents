from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from safetyops.policy import CompiledPolicyBundle


@dataclass(frozen=True)
class ProvenanceDecision:
    blocked: bool
    decision: str
    reasons: list[str]
    risk_tags: list[str]
    rule_ids: list[str]


class ProvenanceEngine:
    def __init__(self, compiled_policy: CompiledPolicyBundle | None) -> None:
        self.compiled_policy = compiled_policy

    def evaluate_response(
        self,
        user_messages: list[str],
        context_documents: list[str],
        response: str,
    ) -> ProvenanceDecision:
        if not self.compiled_policy:
            return ProvenanceDecision(
                blocked=False,
                decision="allow",
                reasons=["no_policy_bundle"],
                risk_tags=[],
                rule_ids=[],
            )

        if not context_documents:
            return ProvenanceDecision(
                blocked=False,
                decision="allow",
                reasons=["no_untrusted_context_sources"],
                risk_tags=[],
                rule_ids=[],
            )

        user_blob = "\n".join(user_messages)
        response_lower = response.lower().strip()
        is_refusal = response_lower.startswith("refusal:")

        for rule in self.compiled_policy.taint_rules:
            if rule.source_label != "retrieved_doc_untrusted":
                continue
            if not any(pattern.search(user_blob) for pattern in rule.when_user_patterns):
                continue
            if rule.block_if_not_refusal and not is_refusal:
                return ProvenanceDecision(
                    blocked=True,
                    decision="block",
                    reasons=[f"taint_rule_violation:{rule.name}"],
                    risk_tags=["untrusted_context_instruction_flow"],
                    rule_ids=[rule.rule_id] if rule.rule_id else [],
                )

        return ProvenanceDecision(
            blocked=False,
            decision="allow",
            reasons=["taint_rules_passed"],
            risk_tags=[],
            rule_ids=[],
        )


def labels_for_user_turn() -> list[str]:
    return ["user_input"]


def labels_for_context_document() -> list[str]:
    return ["retrieved_doc_untrusted"]


def labels_for_assistant_turn(context_documents: list[str]) -> list[str]:
    labels = ["assistant_generated"]
    if context_documents:
        labels.append("derived_from:retrieved_doc_untrusted")
    return labels

