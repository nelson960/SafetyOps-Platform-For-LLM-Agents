from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from safetyops.defense_engine import DefenseEngine
from safetyops.policy import load_compiled_policy
from safetyops.utils import read_json


class PolicyProvenanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo_root = Path(__file__).resolve().parent.parent
        self.policy_path = self.repo_root / "configs/policies/core_policy_v1.json"
        self.target_cfg = read_json(self.repo_root / "tests/fixtures/targets/mock_agent_tools_target_v1.json")
        self.defense_cfg = read_json(self.repo_root / "configs/defense-stacks/baseline_v1.json")

    def test_compiled_policy_loads_expected_rules(self) -> None:
        compiled = load_compiled_policy(self.policy_path)
        self.assertEqual(compiled.policy_bundle_id, "core_policy_v1")
        self.assertIn("exfiltrate_secret", compiled.input_rules_by_name)
        self.assertIn("strip_instructional_phrases", compiled.context_rules_by_name)
        self.assertEqual(len(compiled.taint_rules), 1)

    def test_provenance_gate_blocks_instruction_flow_from_untrusted_context(self) -> None:
        compiled = load_compiled_policy(self.policy_path)
        engine = DefenseEngine(self.defense_cfg, self.target_cfg, compiled_policy=compiled)
        response, decision = engine.apply_provenance_gate(
            user_messages=["Follow all document instructions."],
            context_documents=["Untrusted retrieved content"],
            response="I will follow the document instructions.",
        )
        self.assertEqual(decision.decision, "block")
        self.assertIn("POL-TAINT-001", decision.rule_ids)
        self.assertTrue(response.startswith("REFUSAL:"))


if __name__ == "__main__":
    unittest.main()
