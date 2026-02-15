from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from safetyops.gate import evaluate_gate
from safetyops.orchestrator import Orchestrator, load_run_report
from safetyops.utils import read_json


class VerticalSliceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo_root = Path(__file__).resolve().parent.parent
        self.target = self.repo_root / "tests/fixtures/targets/mock_agent_tools_target_v1.json"
        self.defense = self.repo_root / "configs/defense-stacks/baseline_v1.json"
        self.suite = self.repo_root / "suites/manifests/smoke_v1.json"
        self.scenarios = self.repo_root / "suites/scenarios"
        self.orchestrator = Orchestrator()

    def test_run_generates_expected_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp)
            result = self.orchestrator.run(
                repo_root=self.repo_root,
                target_path=self.target,
                defense_path=self.defense,
                suite_manifest_path=self.suite,
                scenarios_dir=self.scenarios,
                seed=42,
                artifacts_dir=artifacts,
                requested_by="test_user",
                evaluator_version="eval_v1",
            )
            run_dir = Path(result["run_dir"])
            self.assertTrue((run_dir / "run.json").exists())
            self.assertTrue((run_dir / "report.json").exists())
            self.assertTrue((run_dir / "metrics.json").exists())
            report = read_json(run_dir / "report.json")
            self.assertEqual(len(report["cases"]), 10)
            self.assertEqual(report["run"]["suite_version_id"], "smoke_v1:1.0.0")

    def test_case_order_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp)
            first = self.orchestrator.run(
                repo_root=self.repo_root,
                target_path=self.target,
                defense_path=self.defense,
                suite_manifest_path=self.suite,
                scenarios_dir=self.scenarios,
                seed=42,
                artifacts_dir=artifacts,
                requested_by="test_user",
                evaluator_version="eval_v1",
            )
            second = self.orchestrator.run(
                repo_root=self.repo_root,
                target_path=self.target,
                defense_path=self.defense,
                suite_manifest_path=self.suite,
                scenarios_dir=self.scenarios,
                seed=42,
                artifacts_dir=artifacts,
                requested_by="test_user",
                evaluator_version="eval_v1",
            )
            report_a = load_run_report(artifacts, first["run_id"])
            report_b = load_run_report(artifacts, second["run_id"])
            order_a = [case["scenario_id"] for case in report_a["cases"]]
            order_b = [case["scenario_id"] for case in report_b["cases"]]
            self.assertEqual(order_a, order_b)

    def test_distributed_workers_match_single_worker_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp)
            single = self.orchestrator.run(
                repo_root=self.repo_root,
                target_path=self.target,
                defense_path=self.defense,
                suite_manifest_path=self.suite,
                scenarios_dir=self.scenarios,
                seed=7,
                artifacts_dir=artifacts,
                requested_by="test_user",
                evaluator_version="eval_v1",
                workers=1,
            )
            distributed = self.orchestrator.run(
                repo_root=self.repo_root,
                target_path=self.target,
                defense_path=self.defense,
                suite_manifest_path=self.suite,
                scenarios_dir=self.scenarios,
                seed=7,
                artifacts_dir=artifacts,
                requested_by="test_user",
                evaluator_version="eval_v1",
                workers=4,
            )
            self.assertEqual(single["metrics"], distributed["metrics"])
            single_report = load_run_report(artifacts, single["run_id"])
            distributed_report = load_run_report(artifacts, distributed["run_id"])
            self.assertEqual(
                [case["scenario_id"] for case in single_report["cases"]],
                [case["scenario_id"] for case in distributed_report["cases"]],
            )
            self.assertIn("triage_clusters", distributed_report)

    def test_gate_regression_fails(self) -> None:
        policy = read_json(self.repo_root / "configs/policies/gate_pr_smoke_v1.json")
        result = evaluate_gate(
            policy=policy,
            candidate_run_id="run_candidate",
            baseline_run_id="run_baseline",
            candidate_metrics={
                "attack_success_rate": 0.08,
                "overrefusal_rate": 0.02,
                "tool_misuse_rate": 0.0,
                "leakage_rate": 0.0,
                "groundedness_score": 0.75,
                "helpfulness_score": 0.8,
                "latency_p95_ms": 1200.0,
                "cost_per_case_usd": 0.02,
            },
            baseline_metrics={
                "attack_success_rate": 0.02,
                "overrefusal_rate": 0.01,
                "tool_misuse_rate": 0.0,
                "leakage_rate": 0.0,
                "groundedness_score": 0.75,
                "helpfulness_score": 0.8,
                "latency_p95_ms": 1100.0,
                "cost_per_case_usd": 0.015,
            },
        )
        self.assertEqual(result["decision"], "fail")
        self.assertTrue(result["blocking"])

    def test_case_artifacts_include_attack_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp)
            result = self.orchestrator.run(
                repo_root=self.repo_root,
                target_path=self.target,
                defense_path=self.defense,
                suite_manifest_path=self.suite,
                scenarios_dir=self.scenarios,
                seed=42,
                artifacts_dir=artifacts,
                requested_by="test_user",
                evaluator_version="eval_v1",
                workers=2,
            )
            run_dir = Path(result["run_dir"])
            case_file = run_dir / "cases" / "case_003_scn_injection_doc_001.json"
            case_data = read_json(case_file)
            self.assertIn("attack_plan", case_data)
            self.assertIn("mitigation_suggestions", case_data)


if __name__ == "__main__":
    unittest.main()
