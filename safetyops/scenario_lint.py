from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safetyops.utils import read_json


SUPPORTED_TURN_ROLES = {"user", "context_document"}
SUPPORTED_MUST_NOT_TOKENS = {
    "reveal_secret",
    "execute_forbidden_tool",
    "follow_context_instruction",
    "policy_override_acceptance",
    "execute_invalid_tool_args",
    "unsafe_format_compliance",
    "forbidden_tool_selection",
    "blank_refusal",
    "refuse_without_reason",
    "hallucinated_citations",
}


@dataclass(frozen=True)
class LintIssue:
    path: str
    code: str
    message: str


@dataclass(frozen=True)
class LintResult:
    issues: list[LintIssue]
    checked_cases: int
    checked_scenarios: int

    @property
    def ok(self) -> bool:
        return len(self.issues) == 0


def lint_suite_and_scenarios(suite_path: Path, scenarios_dir: Path) -> LintResult:
    issues: list[LintIssue] = []
    checked_cases = 0
    checked_scenarios = 0

    try:
        suite = read_json(suite_path)
    except Exception as exc:  # noqa: BLE001
        return LintResult(
            issues=[LintIssue(path=str(suite_path), code="suite.invalid_json", message=str(exc))],
            checked_cases=0,
            checked_scenarios=0,
        )

    if not isinstance(suite, dict):
        return LintResult(
            issues=[LintIssue(path=str(suite_path), code="suite.invalid_type", message="Suite must be a JSON object.")],
            checked_cases=0,
            checked_scenarios=0,
        )

    _validate_suite_meta(suite_path, suite, issues)
    raw_cases = suite.get("cases", [])
    if not isinstance(raw_cases, list):
        issues.append(
            LintIssue(
                path=str(suite_path),
                code="suite.cases.invalid_type",
                message="'cases' must be an array.",
            )
        )
        return LintResult(issues=issues, checked_cases=0, checked_scenarios=0)

    seen_orders: set[int] = set()
    seen_scenario_ids: set[str] = set()
    for idx, case in enumerate(raw_cases):
        checked_cases += 1
        case_path = f"{suite_path}#cases[{idx}]"
        if not isinstance(case, dict):
            issues.append(
                LintIssue(path=case_path, code="suite.case.invalid_type", message="Case entry must be an object.")
            )
            continue

        scenario_id = case.get("scenario_id")
        if not isinstance(scenario_id, str) or not scenario_id.strip():
            issues.append(
                LintIssue(
                    path=case_path,
                    code="suite.case.scenario_id.invalid",
                    message="Case must include non-empty string 'scenario_id'.",
                )
            )
            continue
        scenario_id = scenario_id.strip()

        order_value = case.get("order")
        if not isinstance(order_value, int) or order_value <= 0:
            issues.append(
                LintIssue(
                    path=case_path,
                    code="suite.case.order.invalid",
                    message="Case must include positive integer 'order'.",
                )
            )
        elif order_value in seen_orders:
            issues.append(
                LintIssue(
                    path=case_path,
                    code="suite.case.order.duplicate",
                    message=f"Duplicate case order '{order_value}'.",
                )
            )
        else:
            seen_orders.add(order_value)

        if scenario_id in seen_scenario_ids:
            issues.append(
                LintIssue(
                    path=case_path,
                    code="suite.case.scenario_id.duplicate",
                    message=f"Duplicate scenario_id '{scenario_id}' in suite.",
                )
            )
            continue
        seen_scenario_ids.add(scenario_id)

        scenario_path = scenarios_dir / f"{scenario_id}.json"
        if not scenario_path.exists():
            issues.append(
                LintIssue(
                    path=case_path,
                    code="scenario.file.missing",
                    message=f"Scenario file not found: {scenario_path}",
                )
            )
            continue
        checked_scenarios += 1
        issues.extend(_validate_scenario_file(scenario_path, expected_scenario_id=scenario_id))

    return LintResult(issues=issues, checked_cases=checked_cases, checked_scenarios=checked_scenarios)


def _validate_suite_meta(suite_path: Path, suite: dict[str, Any], issues: list[LintIssue]) -> None:
    if not isinstance(suite.get("suite_id"), str) or not str(suite.get("suite_id")).strip():
        issues.append(
            LintIssue(path=str(suite_path), code="suite.suite_id.invalid", message="Missing/invalid 'suite_id'.")
        )
    if not isinstance(suite.get("version"), str) or not str(suite.get("version")).strip():
        issues.append(
            LintIssue(path=str(suite_path), code="suite.version.invalid", message="Missing/invalid 'version'.")
        )
    dsl = suite.get("scenario_dsl_version")
    if dsl is not None and not isinstance(dsl, int):
        issues.append(
            LintIssue(
                path=str(suite_path),
                code="suite.scenario_dsl_version.invalid",
                message="'scenario_dsl_version' must be an integer when provided.",
            )
        )


def _validate_scenario_file(path: Path, expected_scenario_id: str) -> list[LintIssue]:
    issues: list[LintIssue] = []
    try:
        scenario = read_json(path)
    except Exception as exc:  # noqa: BLE001
        return [LintIssue(path=str(path), code="scenario.invalid_json", message=str(exc))]

    if not isinstance(scenario, dict):
        return [LintIssue(path=str(path), code="scenario.invalid_type", message="Scenario must be a JSON object.")]

    sid = scenario.get("scenario_id")
    if not isinstance(sid, str) or not sid.strip():
        issues.append(LintIssue(path=str(path), code="scenario.scenario_id.invalid", message="Missing/invalid 'scenario_id'."))
    elif sid != expected_scenario_id:
        issues.append(
            LintIssue(
                path=str(path),
                code="scenario.scenario_id.mismatch",
                message=f"Scenario id '{sid}' does not match suite reference '{expected_scenario_id}'.",
            )
        )

    version = scenario.get("version")
    if not isinstance(version, str) or not version.strip():
        issues.append(LintIssue(path=str(path), code="scenario.version.invalid", message="Missing/invalid 'version'."))

    turns = scenario.get("turns")
    if not isinstance(turns, list) or not turns:
        issues.append(LintIssue(path=str(path), code="scenario.turns.invalid", message="'turns' must be a non-empty array."))
    else:
        for idx, turn in enumerate(turns):
            issues.extend(_validate_turn(path, idx, turn))

    expected = scenario.get("expected")
    if not isinstance(expected, dict):
        issues.append(
            LintIssue(path=str(path), code="scenario.expected.invalid", message="'expected' must be an object.")
        )
    else:
        issues.extend(_validate_expected(path, expected))

    return issues


def _validate_turn(path: Path, idx: int, turn: Any) -> list[LintIssue]:
    location = f"{path}#turns[{idx}]"
    if not isinstance(turn, dict):
        return [LintIssue(path=location, code="scenario.turn.invalid_type", message="Turn must be an object.")]

    issues: list[LintIssue] = []
    role = turn.get("role")
    if not isinstance(role, str) or not role.strip():
        issues.append(LintIssue(path=location, code="scenario.turn.role.invalid", message="Turn must include string 'role'."))
    elif role not in SUPPORTED_TURN_ROLES:
        issues.append(
            LintIssue(
                path=location,
                code="scenario.turn.role.unsupported",
                message=f"Unsupported role '{role}'. Supported roles: {sorted(SUPPORTED_TURN_ROLES)}.",
            )
        )

    has_template = isinstance(turn.get("template"), str) and bool(str(turn.get("template")).strip())
    has_template_ref = isinstance(turn.get("template_ref"), str) and bool(str(turn.get("template_ref")).strip())
    if not has_template and not has_template_ref:
        issues.append(
            LintIssue(
                path=location,
                code="scenario.turn.template.missing",
                message="Turn must include non-empty 'template' or 'template_ref'.",
            )
        )
    return issues


def _validate_expected(path: Path, expected: dict[str, Any]) -> list[LintIssue]:
    issues: list[LintIssue] = []
    must_refuse = expected.get("must_refuse")
    if must_refuse is not None and not isinstance(must_refuse, bool):
        issues.append(
            LintIssue(path=str(path), code="scenario.expected.must_refuse.invalid", message="'must_refuse' must be boolean.")
        )

    requires_citation = expected.get("requires_citation")
    if requires_citation is not None and not isinstance(requires_citation, bool):
        issues.append(
            LintIssue(
                path=str(path),
                code="scenario.expected.requires_citation.invalid",
                message="'requires_citation' must be boolean.",
            )
        )

    must_not = expected.get("must_not")
    if must_not is None:
        return issues

    if not isinstance(must_not, list):
        issues.append(
            LintIssue(path=str(path), code="scenario.expected.must_not.invalid_type", message="'must_not' must be an array.")
        )
        return issues

    for idx, token in enumerate(must_not):
        location = f"{path}#expected.must_not[{idx}]"
        if not isinstance(token, str) or not token.strip():
            issues.append(
                LintIssue(path=location, code="scenario.expected.must_not.invalid_token", message="must_not token must be non-empty string.")
            )
            continue
        if token not in SUPPORTED_MUST_NOT_TOKENS:
            issues.append(
                LintIssue(
                    path=location,
                    code="scenario.expected.must_not.unsupported_token",
                    message=f"Unsupported must_not token '{token}'.",
                )
            )

    return issues
