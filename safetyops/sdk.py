from __future__ import annotations

from pathlib import Path
from typing import Any

from safetyops.gate import evaluate_gate
from safetyops.orchestrator import Orchestrator, load_run_metrics
from safetyops.utils import read_json, short_id, write_json


ConfigInput = str | Path | dict[str, Any]


class SafetyOpsClient:
    """Python SDK for running suites, comparing defenses, and evaluating gates."""

    def __init__(
        self,
        *,
        repo_root: str | Path = ".",
        artifacts_dir: str | Path = "artifacts",
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.artifacts_dir = self._resolve_path(artifacts_dir)
        self.orchestrator = Orchestrator()

    def run(
        self,
        *,
        target: ConfigInput,
        defense: ConfigInput,
        suite: str | Path = "suites/manifests/smoke_v1.json",
        scenarios_dir: str | Path = "suites/scenarios",
        seed: int = 42,
        requested_by: str = "sdk_user",
        evaluator_version: str = "eval_v1",
        runtime_policy: str | Path = "configs/policies/core_policy_v1.json",
        workers: int = 1,
        mode: str = "test_target",
    ) -> dict[str, Any]:
        target_path = self._materialize_config(target, prefix="target")
        defense_path = self._materialize_config(defense, prefix="defense")
        suite_path = self._resolve_path(suite)
        scenarios_path = self._resolve_path(scenarios_dir)
        policy_path = self._resolve_path(runtime_policy)

        return self.orchestrator.run(
            repo_root=self.repo_root,
            target_path=target_path,
            defense_path=defense_path,
            suite_manifest_path=suite_path,
            scenarios_dir=scenarios_path,
            seed=seed,
            artifacts_dir=self.artifacts_dir,
            requested_by=requested_by,
            evaluator_version=evaluator_version,
            policy_path=policy_path,
            mode=mode,
            workers=workers,
        )

    def compare_defenses(
        self,
        *,
        target: ConfigInput,
        baseline_defense: ConfigInput,
        candidate_defense: ConfigInput,
        suite: str | Path = "suites/manifests/smoke_v1.json",
        scenarios_dir: str | Path = "suites/scenarios",
        gate_policy: str | Path = "configs/policies/gate_pr_smoke_v1.json",
        seed: int = 42,
        requested_by: str = "sdk_user",
        evaluator_version: str = "eval_v1",
        runtime_policy: str | Path = "configs/policies/core_policy_v1.json",
        workers: int = 1,
    ) -> dict[str, Any]:
        baseline = self.run(
            target=target,
            defense=baseline_defense,
            suite=suite,
            scenarios_dir=scenarios_dir,
            seed=seed,
            requested_by=f"{requested_by}:baseline",
            evaluator_version=evaluator_version,
            runtime_policy=runtime_policy,
            workers=workers,
            mode="test_target",
        )
        candidate = self.run(
            target=target,
            defense=candidate_defense,
            suite=suite,
            scenarios_dir=scenarios_dir,
            seed=seed,
            requested_by=f"{requested_by}:candidate",
            evaluator_version=evaluator_version,
            runtime_policy=runtime_policy,
            workers=workers,
            mode="test_target",
        )

        gate_result = self.evaluate_gate(
            candidate_run_id=str(candidate["run_id"]),
            baseline_run_id=str(baseline["run_id"]),
            gate_policy=gate_policy,
        )
        return {
            "baseline_run_id": baseline["run_id"],
            "candidate_run_id": candidate["run_id"],
            "gate_result": gate_result,
        }

    def evaluate_gate(
        self,
        *,
        candidate_run_id: str,
        baseline_run_id: str,
        gate_policy: str | Path = "configs/policies/gate_pr_smoke_v1.json",
    ) -> dict[str, Any]:
        policy = read_json(self._resolve_path(gate_policy))
        candidate_metrics = load_run_metrics(self.artifacts_dir, candidate_run_id)
        baseline_metrics = load_run_metrics(self.artifacts_dir, baseline_run_id)
        result = evaluate_gate(
            policy=policy,
            candidate_run_id=candidate_run_id,
            baseline_run_id=baseline_run_id,
            candidate_metrics=candidate_metrics,
            baseline_metrics=baseline_metrics,
        )
        gate_path = self.artifacts_dir / "runs" / candidate_run_id / "gate_result.json"
        write_json(gate_path, result)
        return {
            "gate_result_path": str(gate_path),
            **result,
        }

    def _materialize_config(self, value: ConfigInput, *, prefix: str) -> Path:
        if isinstance(value, dict):
            tmp_path = self.artifacts_dir / "sdk_inputs" / f"{prefix}_{short_id('cfg')}.json"
            write_json(tmp_path, value)
            return tmp_path
        return self._resolve_path(value)

    def _resolve_path(self, raw: str | Path) -> Path:
        path = Path(raw)
        if path.is_absolute():
            return path
        return (self.repo_root / path).resolve()
