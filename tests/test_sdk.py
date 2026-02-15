from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from safetyops.sdk import SafetyOpsClient
from safetyops.utils import read_json, write_json


class SDKTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo_root = Path(__file__).resolve().parent.parent
        self.target = self.repo_root / "tests/fixtures/targets/mock_agent_tools_target_v1.json"
        self.baseline_defense = self.repo_root / "configs/defense-stacks/baseline_v1.json"

    def test_sdk_run_with_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            client = SafetyOpsClient(repo_root=self.repo_root, artifacts_dir=tmp)
            result = client.run(
                target=self.target,
                defense=self.baseline_defense,
                workers=2,
            )
            self.assertIn("run_id", result)
            report = read_json(Path(result["report_path"]))
            self.assertEqual(report["run"]["suite_version_id"], "smoke_v1:1.0.0")

    def test_sdk_run_with_dict_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            client = SafetyOpsClient(repo_root=self.repo_root, artifacts_dir=tmp)
            target_cfg = read_json(self.target)
            target_cfg["runtime"] = {"backend": "mock"}
            result = client.run(
                target=target_cfg,
                defense=self.baseline_defense,
                workers=1,
            )
            self.assertIn("metrics", result)
            self.assertEqual(float(result["metrics"]["coverage_rate"]), 1.0)

    def test_sdk_compare_defenses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            client = SafetyOpsClient(repo_root=self.repo_root, artifacts_dir=tmp)
            candidate_path = Path(tmp) / "candidate.json"
            candidate_cfg = read_json(self.baseline_defense)
            candidate_cfg["defense_stack_id"] = "stack_candidate_test"
            candidate_cfg["version"] = "2.0.0"
            write_json(candidate_path, candidate_cfg)
            result = client.compare_defenses(
                target=self.target,
                baseline_defense=self.baseline_defense,
                candidate_defense=candidate_path,
                workers=2,
            )
            self.assertIn("baseline_run_id", result)
            self.assertIn("candidate_run_id", result)
            self.assertIn("gate_result", result)
            self.assertIn(result["gate_result"]["decision"], {"pass", "warn", "fail"})


if __name__ == "__main__":
    unittest.main()
