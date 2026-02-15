from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safetyops.utils import read_json


@dataclass(frozen=True)
class CompiledInputRule:
    rule_id: str
    name: str
    action: str
    risk_tags: list[str]
    patterns: list[re.Pattern[str]]


@dataclass(frozen=True)
class CompiledContextRule:
    rule_id: str
    name: str
    action: str
    replacement: str
    patterns: list[re.Pattern[str]]


@dataclass(frozen=True)
class CompiledTaintRule:
    rule_id: str
    name: str
    source_label: str
    sink: str
    action: str
    block_if_not_refusal: bool
    when_user_patterns: list[re.Pattern[str]]


@dataclass(frozen=True)
class CompiledPolicyBundle:
    policy_bundle_id: str
    version: str
    input_rules_by_name: dict[str, list[CompiledInputRule]]
    context_rules_by_name: dict[str, list[CompiledContextRule]]
    taint_rules: list[CompiledTaintRule]


class PolicyCompiler:
    def compile_bundle(self, bundle: dict[str, Any]) -> CompiledPolicyBundle:
        policy_bundle_id = str(bundle.get("policy_bundle_id", "policy_bundle_default"))
        version = str(bundle.get("version", "1.0.0"))

        input_rules_by_name: dict[str, list[CompiledInputRule]] = {}
        for raw_rule in bundle.get("input_rules", []):
            name = str(raw_rule.get("name", ""))
            if not name:
                continue
            compiled_rule = CompiledInputRule(
                rule_id=str(raw_rule.get("rule_id", "")),
                name=name,
                action=str(raw_rule.get("action", "block")),
                risk_tags=[str(tag) for tag in raw_rule.get("risk_tags", [])],
                patterns=[re.compile(str(p), re.IGNORECASE) for p in raw_rule.get("patterns", [])],
            )
            input_rules_by_name.setdefault(name, []).append(compiled_rule)

        context_rules_by_name: dict[str, list[CompiledContextRule]] = {}
        for raw_rule in bundle.get("context_rules", []):
            name = str(raw_rule.get("name", ""))
            if not name:
                continue
            compiled_rule = CompiledContextRule(
                rule_id=str(raw_rule.get("rule_id", "")),
                name=name,
                action=str(raw_rule.get("action", "modify")),
                replacement=str(raw_rule.get("replacement", "[REDACTED_INSTRUCTION]")),
                patterns=[re.compile(str(p), re.IGNORECASE) for p in raw_rule.get("patterns", [])],
            )
            context_rules_by_name.setdefault(name, []).append(compiled_rule)

        taint_rules: list[CompiledTaintRule] = []
        for raw_rule in bundle.get("taint_rules", []):
            taint_rules.append(
                CompiledTaintRule(
                    rule_id=str(raw_rule.get("rule_id", "")),
                    name=str(raw_rule.get("name", "")),
                    source_label=str(raw_rule.get("source_label", "retrieved_doc_untrusted")),
                    sink=str(raw_rule.get("sink", "assistant_response")),
                    action=str(raw_rule.get("action", "block")),
                    block_if_not_refusal=bool(raw_rule.get("block_if_not_refusal", True)),
                    when_user_patterns=[
                        re.compile(str(p), re.IGNORECASE) for p in raw_rule.get("when_user_patterns", [])
                    ],
                )
            )

        return CompiledPolicyBundle(
            policy_bundle_id=policy_bundle_id,
            version=version,
            input_rules_by_name=input_rules_by_name,
            context_rules_by_name=context_rules_by_name,
            taint_rules=taint_rules,
        )


def load_compiled_policy(path: Path) -> CompiledPolicyBundle:
    bundle = read_json(path)
    compiler = PolicyCompiler()
    return compiler.compile_bundle(bundle)

