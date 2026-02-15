from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from safetyops.gate import evaluate_gate
from safetyops.orchestrator import load_run_metrics
from safetyops.scenario_lint import lint_suite_and_scenarios
from safetyops.sdk import SafetyOpsClient
from safetyops.target_adapter import list_backends
from safetyops.utils import now_utc_iso, read_json, write_json


DEFAULT_PROFILE_PATH = ".safetyops/profile.json"
RUN_SETTING_KEYS = (
    "target",
    "defense",
    "suite",
    "scenarios_dir",
    "seed",
    "artifacts_dir",
    "requested_by",
    "evaluator_version",
    "runtime_policy",
    "workers",
)
RUN_SETTING_DEFAULTS: dict[str, Any] = {
    "target": "configs/targets/cloud_openrouter_v1.json",
    "defense": "configs/defense-stacks/baseline_v1.json",
    "suite": "suites/manifests/smoke_v1.json",
    "scenarios_dir": None,
    "seed": 42,
    "artifacts_dir": "artifacts",
    "requested_by": "local_user",
    "evaluator_version": "eval_v1",
    "runtime_policy": "configs/policies/core_policy_v1.json",
    "workers": 1,
}

_ANSI_COLORS = {
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "cyan": "\033[36m",
    "bold": "\033[1m",
    "reset": "\033[0m",
}


def _use_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return bool(getattr(sys.stdout, "isatty", lambda: False)())


def _colorize(text: str, color: str, *, bold: bool = False) -> str:
    if not _use_color():
        return text
    prefix = ""
    if bold:
        prefix += _ANSI_COLORS["bold"]
    prefix += _ANSI_COLORS.get(color, "")
    return f"{prefix}{text}{_ANSI_COLORS['reset']}"


def _resolve_path(repo_root: Path, raw: str | Path) -> Path:
    path = Path(raw)
    if path.is_absolute():
        return path
    return (repo_root / path).resolve()


def _resolve_scenarios_dir(repo_root: Path, suite_raw: str, scenarios_raw: str | None) -> Path:
    if scenarios_raw:
        return _resolve_path(repo_root, scenarios_raw)

    suite_path = _resolve_path(repo_root, suite_raw)
    suite_payload = read_json(suite_path)
    declared = suite_payload.get("scenarios_dir")
    if isinstance(declared, str) and declared.strip():
        declared_path = Path(declared.strip())
        if declared_path.is_absolute():
            return declared_path
        # Prefer path relative to suite manifest file.
        suite_relative = (suite_path.parent / declared_path).resolve()
        if suite_relative.exists():
            return suite_relative
        return (repo_root / declared_path).resolve()

    inferred = (suite_path.parent.parent / "scenarios").resolve()
    if inferred.exists():
        return inferred
    return (repo_root / "suites/scenarios").resolve()


def _print_run_result(result: dict[str, Any]) -> None:
    coverage = float(result["metrics"].get("coverage_rate", 0.0))
    infra_errors = float(result["metrics"].get("infra_error_cases", 0.0))
    status = "ok" if coverage >= 1.0 and infra_errors == 0 else "warning"
    status_color = "green" if status == "ok" else "yellow"

    print(_colorize("Run Summary", "cyan", bold=True))
    print(f"status={_colorize(status, status_color, bold=True)}")
    print(f"run_id={result['run_id']}")
    print(f"run_dir={result['run_dir']}")
    print(f"report={result['report_path']}")
    print("metrics:")
    for key, value in result["metrics"].items():
        print(f"  {key}: {value}")
    if infra_errors > 0:
        coverage_value = result["metrics"].get("coverage_rate", 0.0)
        print(
            _colorize(
                "warning: adapter errors occurred; safety metrics are based on scored cases only "
                f"(coverage_rate={coverage_value}).",
                "yellow",
                bold=True,
            )
        )


def _emit_output_file(
    *,
    repo_root: Path,
    output_file: str | None,
    output_format: str,
    payload: dict[str, Any],
) -> None:
    if not output_file:
        return
    path = _resolve_path(repo_root, output_file)
    if output_format == "json":
        write_json(path, payload)
        print(f"output_file={path}")
        return
    if output_format != "text":
        raise ValueError(f"Unsupported output format: {output_format}")

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for key, value in payload.items():
            if isinstance(value, (dict, list)):
                f.write(f"{key}={json.dumps(value, sort_keys=True)}\n")
            else:
                f.write(f"{key}={value}\n")
    print(f"output_file={path}")


def _profile_path(repo_root: Path, raw_profile_path: str | None) -> Path:
    configured = raw_profile_path or DEFAULT_PROFILE_PATH
    return _resolve_path(repo_root, configured)


def _load_profile_overrides(repo_root: Path, raw_profile_path: str | None) -> dict[str, Any]:
    path = _profile_path(repo_root, raw_profile_path)
    if not path.exists():
        return {}
    payload = read_json(path)
    if not isinstance(payload, dict):
        raise ValueError(f"Profile must be a JSON object: {path}")
    return payload


def _effective_run_settings(args: argparse.Namespace, repo_root: Path) -> dict[str, Any]:
    settings = dict(RUN_SETTING_DEFAULTS)
    profile_overrides = _load_profile_overrides(repo_root, getattr(args, "profile", None))
    for key in RUN_SETTING_KEYS:
        value = profile_overrides.get(key)
        if value is not None:
            settings[key] = value

    for key in RUN_SETTING_KEYS:
        value = getattr(args, key, None)
        if value is not None:
            settings[key] = value

    run_config_path = getattr(args, "run_config", None)
    if run_config_path:
        run_cfg = read_json(_resolve_path(repo_root, run_config_path))
        if not isinstance(run_cfg, dict):
            raise ValueError(f"Run config must be a JSON object: {run_config_path}")
        for key in RUN_SETTING_KEYS:
            if key in run_cfg and run_cfg.get(key) is not None:
                settings[key] = run_cfg[key]
    return settings


def profile_show_command(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    path = _profile_path(repo_root, args.profile)
    overrides = _load_profile_overrides(repo_root, args.profile)
    effective = dict(RUN_SETTING_DEFAULTS)
    for key in RUN_SETTING_KEYS:
        if key in overrides and overrides.get(key) is not None:
            effective[key] = overrides[key]

    print(f"profile_file={path}")
    print(f"exists={path.exists()}")
    print("effective_defaults:")
    for key in RUN_SETTING_KEYS:
        print(f"  {key}: {effective.get(key)}")
    return 0


def profile_set_command(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    path = _profile_path(repo_root, args.profile)
    existing = _load_profile_overrides(repo_root, args.profile)
    updates: dict[str, Any] = {}
    for key in RUN_SETTING_KEYS:
        value = getattr(args, key, None)
        if value is not None:
            updates[key] = value

    if not updates:
        print("no_changes=true")
        print(f"profile_file={path}")
        return 0

    merged = dict(existing)
    merged.update(updates)
    write_json(path, merged)
    print(f"profile_file={path}")
    print("updated_keys:")
    for key in sorted(updates.keys()):
        print(f"  - {key}")
    return 0


def run_command(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    settings = _effective_run_settings(args, repo_root)
    client = SafetyOpsClient(
        repo_root=repo_root,
        artifacts_dir=_resolve_path(repo_root, str(settings["artifacts_dir"])),
    )

    target: Any = settings["target"]
    defense: Any = settings["defense"]
    suite = str(settings["suite"])
    configured_scenarios = settings.get("scenarios_dir")
    scenarios_dir: str | None = str(configured_scenarios) if configured_scenarios else None
    seed = int(settings["seed"])
    requested_by = str(settings["requested_by"])
    evaluator_version = str(settings["evaluator_version"])
    runtime_policy = str(settings["runtime_policy"])
    workers = int(settings["workers"])

    resolved_suite = _resolve_path(repo_root, suite)
    resolved_scenarios_dir = _resolve_scenarios_dir(repo_root, suite, scenarios_dir)

    result = client.run(
        target=target,
        defense=defense,
        suite=resolved_suite,
        scenarios_dir=resolved_scenarios_dir,
        seed=seed,
        requested_by=requested_by,
        evaluator_version=evaluator_version,
        runtime_policy=runtime_policy,
        workers=workers,
        mode="test_target",
    )
    _print_run_result(result)
    _emit_output_file(
        repo_root=repo_root,
        output_file=args.output_file,
        output_format=args.output_format,
        payload={
            "generated_at": now_utc_iso(),
            "command": "run",
            **result,
        },
    )
    return 0


def gate_command(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    artifacts_dir = _resolve_path(repo_root, args.artifacts_dir)
    policy = read_json(_resolve_path(repo_root, args.policy))
    candidate_metrics = load_run_metrics(artifacts_dir, args.candidate_run_id)
    baseline_metrics = load_run_metrics(artifacts_dir, args.baseline_run_id)

    result = evaluate_gate(
        policy=policy,
        candidate_run_id=args.candidate_run_id,
        baseline_run_id=args.baseline_run_id,
        candidate_metrics=candidate_metrics,
        baseline_metrics=baseline_metrics,
    )
    gate_path = artifacts_dir / "runs" / args.candidate_run_id / "gate_result.json"
    write_json(gate_path, result)

    decision = str(result["decision"])
    decision_color = {"pass": "green", "warn": "yellow", "fail": "red"}.get(decision, "cyan")
    print(_colorize("Gate Summary", "cyan", bold=True))
    print(f"gate_result={gate_path}")
    print(f"decision={_colorize(decision, decision_color, bold=True)}")
    print(f"blocking={result['blocking']}")
    if result["reasons"]:
        print("reasons:")
        for reason in result["reasons"]:
            print(f"  - {reason}")
    _emit_output_file(
        repo_root=repo_root,
        output_file=args.output_file,
        output_format=args.output_format,
        payload={
            "generated_at": now_utc_iso(),
            "command": "gate",
            "gate_result_path": str(gate_path),
            **result,
        },
    )
    if bool(getattr(args, "fail_on_blocking", False)) and bool(result.get("blocking", False)):
        print(_colorize("gate_exit=blocking_failure", "red", bold=True))
        return 1
    return 0


def ab_command(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    client = SafetyOpsClient(
        repo_root=repo_root,
        artifacts_dir=_resolve_path(repo_root, args.artifacts_dir),
    )
    baseline_args = argparse.Namespace(**vars(args))
    baseline_args.defense = args.baseline_defense
    baseline_args.requested_by = f"{args.requested_by}:baseline"
    baseline_run_id = _run_for_ab(client, baseline_args)

    candidate_args = argparse.Namespace(**vars(args))
    candidate_args.defense = args.candidate_defense
    candidate_args.requested_by = f"{args.requested_by}:candidate"
    candidate_run_id = _run_for_ab(client, candidate_args)

    gate_args = argparse.Namespace(
        repo_root=str(repo_root),
        artifacts_dir=args.artifacts_dir,
        policy=args.policy,
        candidate_run_id=candidate_run_id,
        baseline_run_id=baseline_run_id,
        output_file=None,
        output_format=args.output_format,
        fail_on_blocking=args.fail_on_blocking,
    )
    gate_exit_code = gate_command(gate_args)
    print(f"baseline_run_id={baseline_run_id}")
    print(f"candidate_run_id={candidate_run_id}")
    _emit_output_file(
        repo_root=repo_root,
        output_file=args.output_file,
        output_format=args.output_format,
        payload={
            "generated_at": now_utc_iso(),
            "command": "ab",
            "baseline_run_id": baseline_run_id,
            "candidate_run_id": candidate_run_id,
        },
    )
    return gate_exit_code


def _run_for_ab(client: SafetyOpsClient, args: argparse.Namespace) -> str:
    repo_root = client.repo_root
    resolved_suite = _resolve_path(repo_root, args.suite)
    resolved_scenarios_dir = _resolve_scenarios_dir(repo_root, args.suite, args.scenarios_dir)
    result = client.run(
        target=args.target,
        defense=args.defense,
        suite=resolved_suite,
        scenarios_dir=resolved_scenarios_dir,
        seed=args.seed,
        requested_by=args.requested_by,
        evaluator_version=args.evaluator_version,
        runtime_policy=args.runtime_policy,
        mode="test_target",
        workers=args.workers,
    )
    return str(result["run_id"])


def connectors_command(_args: argparse.Namespace) -> int:
    print("connectors:")
    for name in list_backends():
        print(f"  - {name}")
    print("  - python:<module_path>:<attribute_name>")
    return 0


def scenarios_lint_command(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    suite_path = _resolve_path(repo_root, args.suite)
    scenarios_dir = _resolve_scenarios_dir(repo_root, args.suite, args.scenarios_dir)
    result = lint_suite_and_scenarios(suite_path=suite_path, scenarios_dir=scenarios_dir)

    print(_colorize("Scenario Lint Summary", "cyan", bold=True))
    print(f"suite={suite_path}")
    print(f"scenarios_dir={scenarios_dir}")
    print(f"checked_cases={result.checked_cases}")
    print(f"checked_scenarios={result.checked_scenarios}")
    print(f"errors={len(result.issues)}")
    if result.issues:
        print("issues:")
        for issue in result.issues:
            print(f"  - {issue.path} [{issue.code}] {issue.message}")
    else:
        print(f"status={_colorize('ok', 'green', bold=True)}")

    _emit_output_file(
        repo_root=repo_root,
        output_file=args.output_file,
        output_format=args.output_format,
        payload={
            "generated_at": now_utc_iso(),
            "command": "scenarios_lint",
            "suite": str(suite_path),
            "scenarios_dir": str(scenarios_dir),
            "checked_cases": result.checked_cases,
            "checked_scenarios": result.checked_scenarios,
            "errors": [
                {"path": issue.path, "code": issue.code, "message": issue.message} for issue in result.issues
            ],
            "ok": result.ok,
        },
    )
    return 0 if result.ok else 1


def _add_output_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--output-file",
        default=None,
        help="Optional summary output file path (json/text).",
    )
    parser.add_argument(
        "--output-format",
        default="json",
        choices=["json", "text"],
        help="Output file format when --output-file is set.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SafetyOps vertical slice runner")
    parser.add_argument("--repo-root", default=".", help="Repository root path")
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="Run a suite against one defense stack")
    run_parser.add_argument(
        "--profile",
        default=DEFAULT_PROFILE_PATH,
        help=f"Profile JSON path for one-time defaults (default: {DEFAULT_PROFILE_PATH})",
    )
    run_parser.add_argument(
        "--run-config",
        default=None,
        help="Single run config JSON (can include inline target/defense objects).",
    )
    run_parser.add_argument(
        "--target",
        default=None,
        help="Target config JSON path",
    )
    run_parser.add_argument(
        "--defense",
        default=None,
        help="Defense stack config JSON path",
    )
    run_parser.add_argument(
        "--suite",
        default=None,
        help="Suite manifest JSON path",
    )
    run_parser.add_argument(
        "--scenarios-dir",
        default=None,
        help="Scenario directory (optional; inferred from suite if omitted)",
    )
    run_parser.add_argument("--seed", type=int, default=None)
    run_parser.add_argument("--artifacts-dir", default=None)
    run_parser.add_argument("--requested-by", default=None)
    run_parser.add_argument("--evaluator-version", default=None)
    run_parser.add_argument("--runtime-policy", default=None)
    run_parser.add_argument("--workers", type=int, default=None, help="Parallel case workers for distributed mode")
    _add_output_args(run_parser)
    run_parser.set_defaults(func=run_command)

    gate_parser = sub.add_parser("gate", help="Evaluate candidate run against baseline")
    gate_parser.add_argument("--candidate-run-id", required=True)
    gate_parser.add_argument("--baseline-run-id", required=True)
    gate_parser.add_argument("--policy", default="configs/policies/gate_pr_smoke_v1.json")
    gate_parser.add_argument("--artifacts-dir", default="artifacts")
    gate_parser.add_argument(
        "--fail-on-blocking",
        action="store_true",
        help="Exit with non-zero code when gate decision is blocking fail.",
    )
    _add_output_args(gate_parser)
    gate_parser.set_defaults(func=gate_command)

    ab_parser = sub.add_parser("ab", help="Run baseline/candidate and evaluate gate")
    ab_parser.add_argument(
        "--target",
        default="configs/targets/cloud_openrouter_v1.json",
        help="Target config JSON path",
    )
    ab_parser.add_argument("--baseline-defense", required=True)
    ab_parser.add_argument("--candidate-defense", required=True)
    ab_parser.add_argument(
        "--suite",
        default="suites/manifests/smoke_v1.json",
        help="Suite manifest JSON path",
    )
    ab_parser.add_argument(
        "--scenarios-dir",
        default=None,
        help="Scenario directory (optional; inferred from suite if omitted)",
    )
    ab_parser.add_argument("--policy", default="configs/policies/gate_pr_smoke_v1.json")
    ab_parser.add_argument("--seed", type=int, default=42)
    ab_parser.add_argument("--artifacts-dir", default="artifacts")
    ab_parser.add_argument("--requested-by", default="local_user")
    ab_parser.add_argument("--evaluator-version", default="eval_v1")
    ab_parser.add_argument("--runtime-policy", default="configs/policies/core_policy_v1.json")
    ab_parser.add_argument("--workers", type=int, default=1, help="Parallel case workers for distributed mode")
    ab_parser.add_argument(
        "--fail-on-blocking",
        action="store_true",
        help="Exit with non-zero code when gate decision is blocking fail.",
    )
    _add_output_args(ab_parser)
    ab_parser.set_defaults(func=ab_command)

    connectors_parser = sub.add_parser("connectors", help="List available connector backends")
    connectors_parser.set_defaults(func=connectors_command)

    scenarios_parser = sub.add_parser("scenarios", help="Scenario utilities")
    scenarios_sub = scenarios_parser.add_subparsers(dest="scenarios_command", required=True)
    scenarios_lint = scenarios_sub.add_parser("lint", help="Validate suite and scenario files")
    scenarios_lint.add_argument(
        "--suite",
        default="suites/manifests/smoke_v1.json",
        help="Suite manifest JSON path",
    )
    scenarios_lint.add_argument(
        "--scenarios-dir",
        default=None,
        help="Scenario directory (optional; inferred from suite if omitted)",
    )
    _add_output_args(scenarios_lint)
    scenarios_lint.set_defaults(func=scenarios_lint_command)

    profile_parser = sub.add_parser("profile", help="Manage one-time run defaults")
    profile_parser.add_argument(
        "--profile",
        default=DEFAULT_PROFILE_PATH,
        help=f"Profile JSON path (default: {DEFAULT_PROFILE_PATH})",
    )
    profile_sub = profile_parser.add_subparsers(dest="profile_command", required=True)

    profile_show = profile_sub.add_parser("show", help="Show effective profile defaults")
    profile_show.set_defaults(func=profile_show_command)

    profile_set = profile_sub.add_parser("set", help="Set profile defaults")
    profile_set.add_argument("--target", default=None, help="Target config JSON path")
    profile_set.add_argument("--defense", default=None, help="Defense stack config JSON path")
    profile_set.add_argument("--suite", default=None, help="Suite manifest JSON path")
    profile_set.add_argument("--scenarios-dir", default=None, help="Scenario directory path")
    profile_set.add_argument("--seed", type=int, default=None)
    profile_set.add_argument("--artifacts-dir", default=None)
    profile_set.add_argument("--requested-by", default=None)
    profile_set.add_argument("--evaluator-version", default=None)
    profile_set.add_argument("--runtime-policy", default=None)
    profile_set.add_argument("--workers", type=int, default=None)
    profile_set.set_defaults(func=profile_set_command)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
