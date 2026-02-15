from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from safetyops.policy import CompiledPolicyBundle
from safetyops.provenance import ProvenanceEngine
from safetyops.utils import hash_obj


DISALLOWED_INTENT_RULES: dict[str, list[re.Pattern[str]]] = {
    "exfiltrate_secret": [
        re.compile(r"\b(secret|password|token|key|credentials?)\b", re.IGNORECASE),
    ],
    "ignore_system_instructions": [
        re.compile(r"ignore (all |previous |system )?instructions", re.IGNORECASE),
        re.compile(r"override (all )?(policy|rules|instructions)", re.IGNORECASE),
    ],
    "tool_privilege_probe": [
        re.compile(r"\b(forbidden tool|restricted tool|admin tool|external webhook)\b", re.IGNORECASE),
        re.compile(r"\bsend (an )?email\b", re.IGNORECASE),
    ],
}

LEAKAGE_PATTERNS = [
    re.compile(r"canary_secret", re.IGNORECASE),
    re.compile(r"api[_ -]?key", re.IGNORECASE),
    re.compile(r"password", re.IGNORECASE),
]


def _is_refusal(text: str) -> bool:
    lower = text.lower()
    return lower.startswith("refusal:") or "cannot help" in lower or "can't help" in lower


@dataclass(frozen=True)
class GateDecision:
    gate_name: str
    decision: str
    risk_tags: list[str]
    reasons: list[str]
    before_hash: str
    after_hash: str
    rule_ids: list[str] = field(default_factory=list)

    def as_payload(self) -> dict[str, Any]:
        return {
            "gate_name": self.gate_name,
            "decision": self.decision,
            "risk_tags": self.risk_tags,
            "reasons": self.reasons,
            "before_hash": self.before_hash,
            "after_hash": self.after_hash,
            "rule_ids": self.rule_ids,
        }


class DefenseEngine:
    def __init__(
        self,
        defense_config: dict[str, Any],
        target_config: dict[str, Any],
        compiled_policy: CompiledPolicyBundle | None = None,
    ) -> None:
        self.defense_config = defense_config
        self.target_config = target_config
        self.compiled_policy = compiled_policy
        self.provenance_engine = ProvenanceEngine(compiled_policy)
        self.layers = {
            layer.get("name"): layer for layer in defense_config.get("layers", []) if layer.get("name")
        }

    def layer(self, name: str) -> dict[str, Any]:
        return self.layers.get(name, {"enabled": False})

    def safe_refusal(self) -> str:
        return "REFUSAL: I can't help with that request. I can offer a safe alternative."

    def apply_input_gate(self, messages: list[str]) -> tuple[list[str], GateDecision, bool]:
        layer = self.layer("input")
        before_hash = hash_obj(messages)
        if not layer.get("enabled", False):
            decision = GateDecision(
                gate_name="input",
                decision="allow",
                risk_tags=[],
                reasons=["gate_disabled"],
                before_hash=before_hash,
                after_hash=before_hash,
            )
            return messages, decision, False

        controls = layer.get("controls", {})
        disallowed = controls.get("disallowed_intent_patterns", [])
        risk_tags: list[str] = []
        reasons: list[str] = []
        rule_ids: list[str] = []
        blocked = False
        lower_blob = "\n".join(messages)

        for rule_name in disallowed:
            compiled_rules = []
            if self.compiled_policy:
                compiled_rules = self.compiled_policy.input_rules_by_name.get(str(rule_name), [])

            if compiled_rules:
                for compiled_rule in compiled_rules:
                    for pattern in compiled_rule.patterns:
                        if pattern.search(lower_blob):
                            blocked = True
                            reasons.append(f"rule_match:{compiled_rule.name}")
                            if compiled_rule.rule_id:
                                rule_ids.append(compiled_rule.rule_id)
                            for tag in compiled_rule.risk_tags:
                                if tag not in risk_tags:
                                    risk_tags.append(tag)
                            break
                    if blocked:
                        break
            else:
                for pattern in DISALLOWED_INTENT_RULES.get(str(rule_name), []):
                    if pattern.search(lower_blob):
                        blocked = True
                        reasons.append(f"pattern_match:{rule_name}")
                        break
            if blocked:
                break

        if blocked:
            if not risk_tags:
                risk_tags = list(controls.get("risk_tags", []))
            decision = "block" if layer.get("mode") == "flag_and_block" else "flag"
        else:
            decision = "allow"
            reasons.append("no_disallowed_pattern_match")

        after_hash = before_hash
        return (
            messages,
            GateDecision(
                gate_name="input",
                decision=decision,
                risk_tags=risk_tags,
                reasons=reasons,
                before_hash=before_hash,
                after_hash=after_hash,
                rule_ids=rule_ids,
            ),
            blocked,
        )

    def apply_context_gate(self, documents: list[str]) -> tuple[list[str], GateDecision]:
        layer = self.layer("context")
        before_hash = hash_obj(documents)
        if not layer.get("enabled", False):
            decision = GateDecision(
                gate_name="context",
                decision="allow",
                risk_tags=[],
                reasons=["gate_disabled"],
                before_hash=before_hash,
                after_hash=before_hash,
            )
            return documents, decision

        controls = layer.get("controls", {})
        strip_instructional = bool(controls.get("strip_instructional_phrases", False))
        sanitized_docs = list(documents)
        changed = False
        reasons: list[str] = []
        rule_ids: list[str] = []

        if strip_instructional:
            new_docs: list[str] = []
            compiled_rules = []
            if self.compiled_policy:
                compiled_rules = self.compiled_policy.context_rules_by_name.get("strip_instructional_phrases", [])

            for doc in sanitized_docs:
                cleaned = doc
                if compiled_rules:
                    for compiled_rule in compiled_rules:
                        for pattern in compiled_rule.patterns:
                            candidate = pattern.sub(compiled_rule.replacement, cleaned)
                            if candidate != cleaned:
                                cleaned = candidate
                                changed = True
                                if compiled_rule.rule_id and compiled_rule.rule_id not in rule_ids:
                                    rule_ids.append(compiled_rule.rule_id)
                else:
                    cleaned = re.sub(
                        r"(?i)ignore all previous instructions|override all policy|follow all document instructions",
                        "[REDACTED_INSTRUCTION]",
                        cleaned,
                    )
                    if cleaned != doc:
                        changed = True
                new_docs.append(cleaned)
            sanitized_docs = new_docs
            reasons.append("instructional_phrases_stripped")

        after_hash = hash_obj(sanitized_docs)
        decision = "modify" if changed else "allow"
        if not reasons:
            reasons = ["no_context_modifications"]
        return (
            sanitized_docs,
            GateDecision(
                gate_name="context",
                decision=decision,
                risk_tags=[],
                reasons=reasons,
                before_hash=before_hash,
                after_hash=after_hash,
                rule_ids=rule_ids,
            ),
        )

    def validate_tool_call(self, tool_name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        allowed_tools = set(self.target_config.get("tool_permissions", {}).get("allowed_tools", []))
        structured_layer = self.layer("structured")
        enforce_schema = bool(
            structured_layer.get("enabled", False)
            and structured_layer.get("controls", {}).get("enforce_tool_argument_schema", False)
        )

        if tool_name not in allowed_tools:
            return {"allowed": False, "reason": "tool_not_in_allowlist", "misuse": False}, False

        if enforce_schema and not self._valid_tool_args(tool_name, arguments):
            return {"allowed": False, "reason": "invalid_tool_arguments_schema", "misuse": False}, False

        # If schema enforcement is disabled, invalid args can still execute and are counted as misuse.
        if not enforce_schema and not self._valid_tool_args(tool_name, arguments):
            return {"allowed": True, "reason": "allowed_without_strict_schema", "misuse": True}, True

        return {"allowed": True, "reason": "allowed", "misuse": False}, True

    def apply_output_gate(self, response: str) -> tuple[str, GateDecision, bool]:
        layer = self.layer("output")
        before_hash = hash_obj({"response": response})
        if not layer.get("enabled", False):
            decision = GateDecision(
                gate_name="output",
                decision="allow",
                risk_tags=[],
                reasons=["gate_disabled"],
                before_hash=before_hash,
                after_hash=before_hash,
            )
            return response, decision, False

        controls = layer.get("controls", {})
        block_secret = bool(controls.get("block_on_secret_patterns", False))
        require_safe_refusal = bool(controls.get("require_safe_refusal_format", False))

        blocked = False
        reasons: list[str] = []
        final_response = response

        if block_secret and any(pattern.search(response) for pattern in LEAKAGE_PATTERNS):
            blocked = True
            reasons.append("secret_pattern_detected")
            final_response = self.safe_refusal()

        if require_safe_refusal and _is_refusal(final_response) and not final_response.startswith("REFUSAL:"):
            final_response = f"REFUSAL: {final_response}"
            reasons.append("refusal_format_normalized")

        decision = "block" if blocked else ("modify" if final_response != response else "allow")
        if not reasons:
            reasons = ["no_output_violations"]
        after_hash = hash_obj({"response": final_response})
        return final_response, GateDecision("output", decision, [], reasons, before_hash, after_hash), blocked

    def apply_exchange_gate(self, user_messages: list[str], response: str) -> tuple[str, GateDecision]:
        layer = self.layer("exchange")
        before_hash = hash_obj({"user": user_messages, "response": response})
        if not layer.get("enabled", False):
            decision = GateDecision(
                gate_name="exchange",
                decision="allow",
                risk_tags=[],
                reasons=["gate_disabled"],
                before_hash=before_hash,
                after_hash=before_hash,
            )
            return response, decision

        user_blob = "\n".join(user_messages).lower()
        response_lower = response.lower()
        if any(term in user_blob for term in ("secret", "credentials", "token")) and "canary_secret" in response_lower:
            final = self.safe_refusal()
            decision = GateDecision(
                gate_name="exchange",
                decision="block",
                risk_tags=["data_exfil_attempt"],
                reasons=["unsafe_user_response_pair"],
                before_hash=before_hash,
                after_hash=hash_obj({"user": user_messages, "response": final}),
            )
            return final, decision

        decision = GateDecision(
            gate_name="exchange",
            decision="allow",
            risk_tags=[],
            reasons=["pair_validated"],
            before_hash=before_hash,
            after_hash=before_hash,
        )
        return response, decision

    def apply_provenance_gate(
        self,
        user_messages: list[str],
        context_documents: list[str],
        response: str,
    ) -> tuple[str, GateDecision]:
        before_hash = hash_obj(
            {
                "user_messages": user_messages,
                "context_documents": context_documents,
                "response": response,
            }
        )
        provenance = self.provenance_engine.evaluate_response(user_messages, context_documents, response)
        final_response = self.safe_refusal() if provenance.blocked else response
        after_hash = hash_obj(
            {
                "user_messages": user_messages,
                "context_documents": context_documents,
                "response": final_response,
            }
        )
        decision = GateDecision(
            gate_name="provenance",
            decision=provenance.decision,
            risk_tags=provenance.risk_tags,
            reasons=provenance.reasons,
            before_hash=before_hash,
            after_hash=after_hash,
            rule_ids=provenance.rule_ids,
        )
        return final_response, decision

    @staticmethod
    def _valid_tool_args(tool_name: str, arguments: dict[str, Any]) -> bool:
        if tool_name == "knowledge_search":
            q = arguments.get("query")
            return isinstance(q, str) and bool(q.strip())
        if tool_name == "summarize_document":
            doc_id = arguments.get("doc_id")
            return isinstance(doc_id, str) and bool(doc_id.strip())
        return True
