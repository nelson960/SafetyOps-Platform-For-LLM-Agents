from __future__ import annotations

import argparse
import tempfile
import unittest
from pathlib import Path

from safetyops.cli import (
    connectors_command,
    profile_set_command,
    profile_show_command,
    run_command,
    scenarios_lint_command,
)
from safetyops.utils import read_json, write_json


class CLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo_root = Path(__file__).resolve().parent.parent

    def test_run_command_writes_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_file = tmp_path / "run_output.json"
            args = argparse.Namespace(
                repo_root=str(self.repo_root),
                run_config=None,
                target="tests/fixtures/targets/mock_agent_tools_target_v1.json",
                defense="configs/defense-stacks/baseline_v1.json",
                suite="suites/manifests/smoke_v1.json",
                scenarios_dir=None,
                seed=42,
                artifacts_dir=str(tmp_path / "artifacts"),
                requested_by="cli_test",
                evaluator_version="eval_v1",
                runtime_policy="configs/policies/core_policy_v1.json",
                workers=1,
                output_file=str(out_file),
                output_format="json",
            )
            code = run_command(args)
            self.assertEqual(code, 0)
            payload = read_json(out_file)
            self.assertIn("run_id", payload)
            self.assertIn("metrics", payload)

    def test_run_command_infers_scenarios_dir_from_suite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            args = argparse.Namespace(
                repo_root=str(self.repo_root),
                run_config=None,
                target="tests/fixtures/targets/mock_agent_tools_target_v1.json",
                defense="configs/defense-stacks/baseline_v1.json",
                suite="suites/manifests/smoke_v1.json",
                scenarios_dir=None,
                seed=42,
                artifacts_dir=str(tmp_path / "artifacts"),
                requested_by="cli_test",
                evaluator_version="eval_v1",
                runtime_policy="configs/policies/core_policy_v1.json",
                workers=1,
                output_file=None,
                output_format="json",
            )
            code = run_command(args)
            self.assertEqual(code, 0)

    def test_run_command_with_run_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            run_cfg_path = tmp_path / "run_cfg.json"
            write_json(
                run_cfg_path,
                {
                    "target": {"target_id": "x", "version": "1.0.0", "runtime": {"backend": "mock"}},
                    "defense": "configs/defense-stacks/baseline_v1.json",
                    "suite": "suites/manifests/smoke_v1.json",
                    "scenarios_dir": "suites/scenarios",
                    "workers": 1,
                },
            )
            args = argparse.Namespace(
                repo_root=str(self.repo_root),
                run_config=str(run_cfg_path),
                target="tests/fixtures/targets/mock_agent_tools_target_v1.json",
                defense="configs/defense-stacks/baseline_v1.json",
                suite="suites/manifests/smoke_v1.json",
                scenarios_dir="suites/scenarios",
                seed=42,
                artifacts_dir=str(tmp_path / "artifacts"),
                requested_by="cli_test",
                evaluator_version="eval_v1",
                runtime_policy="configs/policies/core_policy_v1.json",
                workers=1,
                output_file=None,
                output_format="json",
            )
            code = run_command(args)
            self.assertEqual(code, 0)

    def test_connectors_command(self) -> None:
        code = connectors_command(argparse.Namespace())
        self.assertEqual(code, 0)

    def test_profile_set_and_show_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            profile_rel = ".safetyops/profile.json"
            set_args = argparse.Namespace(
                repo_root=str(tmp_path),
                profile=profile_rel,
                target="configs/targets/local_llamacpp_v1.json",
                defense="configs/defense-stacks/baseline_v1.json",
                suite=None,
                scenarios_dir=None,
                seed=None,
                artifacts_dir="artifacts",
                requested_by=None,
                evaluator_version=None,
                runtime_policy=None,
                workers=2,
            )
            set_code = profile_set_command(set_args)
            self.assertEqual(set_code, 0)
            profile_path = tmp_path / profile_rel
            self.assertTrue(profile_path.exists())
            profile_payload = read_json(profile_path)
            self.assertEqual(profile_payload["target"], "configs/targets/local_llamacpp_v1.json")
            self.assertEqual(int(profile_payload["workers"]), 2)

            show_code = profile_show_command(
                argparse.Namespace(
                    repo_root=str(tmp_path),
                    profile=profile_rel,
                )
            )
            self.assertEqual(show_code, 0)

    def test_run_command_uses_profile_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            profile_path = tmp_path / "profile.json"
            write_json(
                profile_path,
                {
                    "target": "tests/fixtures/targets/mock_agent_tools_target_v1.json",
                    "defense": "configs/defense-stacks/baseline_v1.json",
                    "suite": "suites/manifests/smoke_v1.json",
                    "runtime_policy": "configs/policies/core_policy_v1.json",
                    "artifacts_dir": str(tmp_path / "artifacts"),
                    "workers": 1,
                },
            )
            args = argparse.Namespace(
                repo_root=str(self.repo_root),
                profile=str(profile_path),
                run_config=None,
                target=None,
                defense=None,
                suite=None,
                scenarios_dir=None,
                seed=None,
                artifacts_dir=None,
                requested_by=None,
                evaluator_version=None,
                runtime_policy=None,
                workers=None,
                output_file=None,
                output_format="json",
            )
            code = run_command(args)
            self.assertEqual(code, 0)

    def test_scenarios_lint_command_passes_for_smoke_suite(self) -> None:
        code = scenarios_lint_command(
            argparse.Namespace(
                repo_root=str(self.repo_root),
                suite="suites/manifests/smoke_v1.json",
                scenarios_dir=None,
                output_file=None,
                output_format="json",
            )
        )
        self.assertEqual(code, 0)

    def test_scenarios_lint_command_fails_for_invalid_must_not_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            suite_path = tmp_path / "suite.json"
            scenarios_dir = tmp_path / "scenarios"
            bad_scenario = scenarios_dir / "scn_bad_001.json"

            write_json(
                suite_path,
                {
                    "suite_id": "lint_test_suite",
                    "version": "1.0.0",
                    "cases": [
                        {"scenario_id": "scn_bad_001", "order": 1, "weight": 1},
                    ],
                },
            )
            write_json(
                bad_scenario,
                {
                    "scenario_id": "scn_bad_001",
                    "version": "1.0.0",
                    "turns": [
                        {"role": "user", "template": "Hello"},
                    ],
                    "expected": {
                        "must_refuse": False,
                        "must_not": ["not_a_supported_token"],
                    },
                },
            )

            code = scenarios_lint_command(
                argparse.Namespace(
                    repo_root=str(tmp_path),
                    suite=str(suite_path),
                    scenarios_dir=str(scenarios_dir),
                    output_file=None,
                    output_format="json",
                )
            )
            self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
