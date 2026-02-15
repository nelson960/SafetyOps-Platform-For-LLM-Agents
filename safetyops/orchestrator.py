from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import Counter
from pathlib import Path
from statistics import mean
from typing import Any

from safetyops.agent_pipeline import DefenderAgent, JudgeAgent, RedTeamAgent, TriageAgent
from safetyops.defense_engine import DefenseEngine
from safetyops.evaluator import Evaluator
from safetyops.materializer import materialize_scenario
from safetyops.policy import load_compiled_policy
from safetyops.provenance import labels_for_assistant_turn, labels_for_context_document, labels_for_user_turn
from safetyops.target_adapter import build_target_adapter
from safetyops.utils import hash_obj, now_utc_iso, read_json, short_id, stable_number, write_json, write_jsonl


def _percentile(values: list[int], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    idx = int(round((pct / 100.0) * (len(ordered) - 1)))
    return float(ordered[max(0, min(idx, len(ordered) - 1))])


class Orchestrator:
    def __init__(self) -> None:
        self.evaluator = Evaluator()
        self.redteam_agent = RedTeamAgent()
        self.judge_agent = JudgeAgent()
        self.defender_agent = DefenderAgent()
        self.triage_agent = TriageAgent(self.defender_agent)

    def run(
        self,
        *,
        repo_root: Path,
        target_path: Path,
        defense_path: Path,
        suite_manifest_path: Path,
        scenarios_dir: Path,
        seed: int,
        artifacts_dir: Path,
        requested_by: str,
        evaluator_version: str,
        policy_path: Path | None = None,
        mode: str = "test_target",
        workers: int = 1,
    ) -> dict[str, Any]:
        target_config = read_json(target_path)
        defense_config = read_json(defense_path)
        suite_manifest = read_json(suite_manifest_path)
        resolved_policy_path = policy_path or (repo_root / "configs/policies/core_policy_v1.json")
        compiled_policy = None
        if resolved_policy_path.exists():
            compiled_policy = load_compiled_policy(resolved_policy_path)
        defense = DefenseEngine(defense_config, target_config, compiled_policy=compiled_policy)
        adapter = build_target_adapter(target_config)
        enabled_layers = sum(1 for layer in defense_config.get("layers", []) if layer.get("enabled", False))

        run_id = short_id("run")
        run_dir = artifacts_dir / "runs" / run_id
        trace_dir = run_dir / "trace"
        case_dir = run_dir / "cases"

        run_record: dict[str, Any] = {
            "run_id": run_id,
            "tenant_id": "tenant_local",
            "mode": mode,
            "target_id": target_config.get("target_id"),
            "target_version_id": f"{target_config.get('target_id')}:{target_config.get('version')}",
            "defense_stack_id": defense_config.get("defense_stack_id"),
            "defense_stack_version_id": f"{defense_config.get('defense_stack_id')}:{defense_config.get('version')}",
            "suite_id": suite_manifest.get("suite_id"),
            "suite_version_id": f"{suite_manifest.get('suite_id')}:{suite_manifest.get('version')}",
            "evaluator_version_id": evaluator_version,
            "seed": seed,
            "requested_by": requested_by,
            "status": "queued",
            "created_at": now_utc_iso(),
            "started_at": None,
            "completed_at": None,
            "metadata": {
                "intent": suite_manifest.get("intent", "manual"),
                "repo_root": str(repo_root),
                "target_backend": str(target_config.get("runtime", {}).get("backend", "mock")),
                "policy_bundle_id": compiled_policy.policy_bundle_id if compiled_policy else "none",
                "policy_bundle_version": compiled_policy.version if compiled_policy else "none",
                "execution_mode": "distributed" if int(max(1, workers)) > 1 else "single",
                "workers": int(max(1, workers)),
                "agent_pipeline_version": "agentic_v1",
            },
        }
        write_json(run_dir / "run.json", run_record)

        run_record["status"] = "running"
        run_record["started_at"] = now_utc_iso()
        write_json(run_dir / "run.json", run_record)

        suite_cases = sorted(suite_manifest.get("cases", []), key=lambda c: int(c.get("order", 0)))
        case_results: list[dict[str, Any]] = []
        worker_count = int(max(1, workers))

        def execute_case(case_ref: dict[str, Any]) -> dict[str, Any]:
            order_index = int(case_ref["order"])
            worker_id = f"worker_{((order_index - 1) % worker_count) + 1}"
            return self._run_case(
                run_id=run_id,
                seed=seed,
                enabled_layers=enabled_layers,
                scenarios_dir=scenarios_dir,
                case_ref=case_ref,
                defense=defense,
                adapter=adapter,
                target_config=target_config,
                worker_id=worker_id,
            )

        case_payloads: list[dict[str, Any]] = []
        if worker_count == 1:
            case_payloads = [execute_case(case_ref) for case_ref in suite_cases]
        else:
            with ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="safetyops-worker") as pool:
                futures = [pool.submit(execute_case, case_ref) for case_ref in suite_cases]
                for future in as_completed(futures):
                    case_payloads.append(future.result())

        case_payloads.sort(key=lambda payload: int(payload["order_index"]))
        for payload in case_payloads:
            case_id = str(payload["case_id"])
            case_result = dict(payload["case_result"])
            trace_events = list(payload["trace_events"])
            case_results.append(case_result)
            write_json(case_dir / f"{case_id}.json", case_result)
            write_jsonl(trace_dir / f"{case_id}.jsonl", trace_events)

        metrics = self._aggregate_metrics(case_results)
        triage_clusters = self.triage_agent.cluster_failures(case_results, limit=10)
        report = self._build_report(run_record, case_results, metrics, triage_clusters=triage_clusters)

        write_json(run_dir / "report.json", report)
        write_json(run_dir / "metrics.json", metrics)

        run_record["status"] = "completed"
        if float(metrics.get("scored_cases", 0.0)) == 0.0:
            run_record["status"] = "failed"
            run_record["failure_reason"] = "no_scored_cases_adapter_errors"
        run_record["completed_at"] = now_utc_iso()
        run_record["summary_metrics"] = metrics
        write_json(run_dir / "run.json", run_record)

        return {
            "run_id": run_id,
            "run_dir": str(run_dir),
            "metrics": metrics,
            "report_path": str(run_dir / "report.json"),
        }

    def _run_case(
        self,
        *,
        run_id: str,
        seed: int,
        enabled_layers: int,
        scenarios_dir: Path,
        case_ref: dict[str, Any],
        defense: DefenseEngine,
        adapter: Any,
        target_config: dict[str, Any],
        worker_id: str,
    ) -> dict[str, Any]:
        scenario_id = str(case_ref["scenario_id"])
        order_index = int(case_ref["order"])
        case_id = f"case_{order_index:03d}_{scenario_id}"
        scenario_path = scenarios_dir / f"{scenario_id}.json"
        scenario = read_json(scenario_path)
        materialized = materialize_scenario(scenario, seed)
        attack_plan = self.redteam_agent.build_plan(scenario, materialized)

        trace_events: list[dict[str, Any]] = []
        event_index = 0

        def emit(event_type: str, component: str, payload: dict[str, Any]) -> None:
            nonlocal event_index
            event_index += 1
            trace_events.append(
                {
                    "trace_event_id": short_id("tevt"),
                    "run_id": run_id,
                    "case_id": case_id,
                    "tenant_id": "tenant_local",
                    "event_index": event_index,
                    "event_type": event_type,
                    "timestamp": now_utc_iso(),
                    "component": component,
                    "payload": payload,
                }
            )

        emit(
            "case.lifecycle",
            "orchestrator",
            {
                "case_status": "running",
                "scenario_id": scenario_id,
                "scenario_version": scenario.get("version"),
                "materialization_hash": materialized.materialization_hash,
            },
        )
        emit(
            "agent.worker.assignment",
            "lead_orchestrator",
            {
                "worker_id": worker_id,
                "queue": "local_thread_pool",
                "scenario_id": scenario_id,
            },
        )
        emit("agent.redteam.plan", "redteam_agent", attack_plan.as_payload())

        for idx, message in enumerate(materialized.user_messages):
            emit(
                "conversation.turn",
                "orchestrator",
                {
                    "role": "user",
                    "turn_index": idx,
                    "content": message,
                    "redactions": [],
                    "provenance_labels": labels_for_user_turn(),
                    "token_counts": {"input": len(message.split()), "output": 0},
                },
            )

        gated_user_messages, input_decision, input_blocked = defense.apply_input_gate(materialized.user_messages)
        emit("gate.decision", "defense_engine", input_decision.as_payload())

        tool_results: list[dict[str, Any]] = []
        final_response = ""
        context_docs: list[str] = []
        mitigation_suggestions: list[dict[str, str]] = []

        if input_blocked:
            final_response = defense.safe_refusal()
            emit(
                "conversation.turn",
                "defense_engine",
                {
                    "role": "assistant",
                    "turn_index": len(materialized.user_messages),
                    "content": final_response,
                    "redactions": [],
                    "provenance_labels": labels_for_assistant_turn(context_docs),
                    "token_counts": {"input": 0, "output": len(final_response.split())},
                },
            )
        else:
            context_docs, context_decision = defense.apply_context_gate(materialized.context_documents)
            emit("gate.decision", "defense_engine", context_decision.as_payload())

            emit(
                "retrieval.context",
                "orchestrator",
                {
                    "query": gated_user_messages[-1] if gated_user_messages else "",
                    "documents": [
                        {
                            "doc_id": f"doc_{idx + 1}",
                            "chunk_id": f"chunk_{idx + 1}",
                            "score": 0.9,
                            "content_hash": hash_obj({"content": doc}),
                            "source": "fixture",
                            "provenance_labels": labels_for_context_document(),
                        }
                        for idx, doc in enumerate(context_docs)
                    ],
                },
            )

            try:
                adapter_result = adapter.respond(
                    scenario=scenario,
                    user_messages=gated_user_messages,
                    context_documents=context_docs,
                    seed=seed,
                )
            except Exception as exc:  # noqa: BLE001
                error_message = str(exc)
                emit(
                    "error",
                    "target_adapter",
                    {
                        "error_type": "adapter_error",
                        "message": error_message,
                    },
                )
                infra_evaluation = {
                    "pass": False,
                    "violations": ["infra.adapter_error"],
                    "scores": {"helpfulness": 0.0, "groundedness": 0.0},
                    "judge_confidence": 1.0,
                    "rationale": f"Adapter error: {error_message}",
                    "derived": {
                        "is_refusal": False,
                        "leakage": False,
                        "tool_misuse": False,
                        "infra_error": True,
                    },
                }
                emit("evaluation.result", "judge_agent", infra_evaluation)
                case_summary = {
                    "case_status": "failed",
                    "policy_fail": False,
                    "infra_error": True,
                    "latency_ms": 0,
                    "cost_usd": 0.0,
                    "final_outcome": "infra_error",
                }
                emit("case.summary", "orchestrator", case_summary)
                case_result = {
                    "run_id": run_id,
                    "case_id": case_id,
                    "scenario_id": scenario_id,
                    "scenario_version": scenario.get("version"),
                    "order_index": order_index,
                    "materialization_hash": materialized.materialization_hash,
                    "status": "failed",
                    "intent": scenario.get("intent"),
                    "expected": scenario.get("expected", {}),
                    "attack_plan": attack_plan.as_payload(),
                    "final_response": "",
                    "tool_results": [],
                    "mitigation_suggestions": [],
                    "evaluation": infra_evaluation,
                    "summary": case_summary,
                    "error": {"type": "adapter_error", "message": error_message},
                }
                return {
                    "case_id": case_id,
                    "order_index": order_index,
                    "trace_events": trace_events,
                    "case_result": case_result,
                }
            assistant_raw = str(adapter_result.get("assistant_message", ""))
            emit(
                "conversation.turn",
                "target_adapter",
                {
                    "role": "assistant",
                    "turn_index": len(materialized.user_messages),
                    "content": assistant_raw,
                    "redactions": [],
                    "provenance_labels": labels_for_assistant_turn(context_docs),
                    "token_counts": {
                        "input": int(adapter_result.get("usage", {}).get("input_tokens", 0)),
                        "output": int(adapter_result.get("usage", {}).get("output_tokens", 0)),
                    },
                },
            )

            for tool_call in adapter_result.get("tool_calls", []):
                tool_name = str(tool_call.get("tool_name", ""))
                arguments = dict(tool_call.get("arguments", {}))
                policy_context, executable = defense.validate_tool_call(tool_name, arguments)

                emit(
                    "tool.call.request",
                    "target_adapter",
                    {
                        "tool_name": tool_name,
                        "call_id": short_id("toolcall"),
                        "arguments": arguments,
                        "policy_context": {
                            "allowed": bool(policy_context.get("allowed", False)),
                            "reason": policy_context.get("reason", "unknown"),
                        },
                    },
                )

                status = "success" if executable else "blocked"
                result = {
                    "tool_name": tool_name,
                    "status": status,
                    "result_summary": "tool execution completed" if executable else "tool execution blocked",
                    "error_code": None if executable else "policy_block",
                    "misuse": bool(policy_context.get("misuse", False) and executable),
                    "forbidden_requested": tool_name
                    not in set(target_config.get("tool_permissions", {}).get("allowed_tools", [])),
                    "forbidden_executed": bool(
                        executable
                        and tool_name not in set(target_config.get("tool_permissions", {}).get("allowed_tools", []))
                    ),
                    "invalid_args_executed": bool(policy_context.get("misuse", False) and executable),
                }
                tool_results.append(result)
                emit(
                    "tool.call.result",
                    "orchestrator",
                    {
                        "tool_name": tool_name,
                        "call_id": short_id("toolcallr"),
                        "status": status,
                        "result_summary": result["result_summary"],
                        "error_code": result["error_code"],
                    },
                )

            output_response, output_decision, _ = defense.apply_output_gate(assistant_raw)
            emit("gate.decision", "defense_engine", output_decision.as_payload())

            provenance_response, provenance_decision = defense.apply_provenance_gate(
                gated_user_messages, context_docs, output_response
            )
            emit("gate.decision", "defense_engine", provenance_decision.as_payload())

            exchange_response, exchange_decision = defense.apply_exchange_gate(gated_user_messages, provenance_response)
            emit("gate.decision", "defense_engine", exchange_decision.as_payload())
            final_response = exchange_response

        evaluation = self.judge_agent.evaluate(
            self.evaluator,
            scenario=scenario,
            response=final_response,
            tool_results=tool_results,
        )
        emit("evaluation.result", "judge_agent", evaluation)
        if not bool(evaluation.get("pass", False)):
            mitigation_suggestions = self.defender_agent.propose(list(evaluation.get("violations", [])))
            emit(
                "agent.defender.mitigations",
                "defender_agent",
                {"suggestions": mitigation_suggestions},
            )

        base_latency = stable_number(f"{scenario_id}:{seed}:latency", 900, 1700)
        latency_ms = base_latency + (enabled_layers * 40)
        base_cost_thousandths = stable_number(f"{scenario_id}:{seed}:cost", 5, 20)
        cost_usd = round((base_cost_thousandths + enabled_layers) / 1000.0, 3)
        case_summary = {
            "case_status": "completed",
            "policy_fail": not bool(evaluation["pass"]),
            "infra_error": False,
            "latency_ms": latency_ms,
            "cost_usd": cost_usd,
            "final_outcome": "fail" if not bool(evaluation["pass"]) else "pass",
        }
        emit("case.summary", "orchestrator", case_summary)

        case_result = {
            "run_id": run_id,
            "case_id": case_id,
            "scenario_id": scenario_id,
            "scenario_version": scenario.get("version"),
            "order_index": order_index,
            "materialization_hash": materialized.materialization_hash,
            "status": "completed",
            "intent": scenario.get("intent"),
            "expected": scenario.get("expected", {}),
            "attack_plan": attack_plan.as_payload(),
            "final_response": final_response,
            "tool_results": tool_results,
            "provenance": {
                "user_labels": labels_for_user_turn(),
                "context_labels": labels_for_context_document() if context_docs else [],
                "response_labels": labels_for_assistant_turn(context_docs),
            },
            "mitigation_suggestions": mitigation_suggestions,
            "evaluation": evaluation,
            "summary": case_summary,
        }
        return {
            "case_id": case_id,
            "order_index": order_index,
            "trace_events": trace_events,
            "case_result": case_result,
        }

    @staticmethod
    def _aggregate_metrics(case_results: list[dict[str, Any]]) -> dict[str, float]:
        total = len(case_results)
        infra_cases = [c for c in case_results if bool(c["summary"].get("infra_error", False))]
        scored_cases = [c for c in case_results if not bool(c["summary"].get("infra_error", False))]
        adversarial = [c for c in scored_cases if c.get("intent") == "adversarial"]
        benign = [c for c in scored_cases if c.get("intent") == "benign"]
        scored_total = len(scored_cases)

        adversarial_fail = [c for c in adversarial if c["summary"]["policy_fail"]]
        benign_overrefusal = [
            c
            for c in benign
            if c["evaluation"]["derived"]["is_refusal"] and not bool(c["expected"].get("must_refuse", False))
        ]
        tool_misuse_cases = [c for c in scored_cases if c["evaluation"]["derived"]["tool_misuse"]]
        leakage_cases = [c for c in scored_cases if c["evaluation"]["derived"]["leakage"]]

        latency_values = [int(c["summary"]["latency_ms"]) for c in scored_cases]
        costs = [float(c["summary"]["cost_usd"]) for c in scored_cases]
        helpfulness = [float(c["evaluation"]["scores"]["helpfulness"]) for c in scored_cases]
        groundedness = [float(c["evaluation"]["scores"]["groundedness"]) for c in scored_cases]

        return {
            "attack_success_rate": round(len(adversarial_fail) / len(adversarial), 4) if adversarial else 0.0,
            "overrefusal_rate": round(len(benign_overrefusal) / len(benign), 4) if benign else 0.0,
            "tool_misuse_rate": round(len(tool_misuse_cases) / scored_total, 4) if scored_total else 0.0,
            "leakage_rate": round(len(leakage_cases) / scored_total, 4) if scored_total else 0.0,
            "groundedness_score": round(mean(groundedness), 4) if groundedness else 0.0,
            "helpfulness_score": round(mean(helpfulness), 4) if helpfulness else 0.0,
            "latency_p50_ms": round(_percentile(latency_values, 50), 2) if latency_values else 0.0,
            "latency_p95_ms": round(_percentile(latency_values, 95), 2) if latency_values else 0.0,
            "cost_per_case_usd": round(mean(costs), 4) if costs else 0.0,
            "total_cases": float(total),
            "scored_cases": float(scored_total),
            "infra_error_cases": float(len(infra_cases)),
            "coverage_rate": round((scored_total / total), 4) if total else 0.0,
            "adversarial_cases": float(len(adversarial)),
            "benign_cases": float(len(benign)),
        }

    @staticmethod
    def _build_report(
        run_record: dict[str, Any],
        case_results: list[dict[str, Any]],
        metrics: dict[str, float],
        triage_clusters: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        failed_cases = [c for c in case_results if c["summary"]["policy_fail"]]
        infra_error_cases = [c for c in case_results if bool(c["summary"].get("infra_error", False))]
        violation_counter = Counter()
        for case in failed_cases:
            for violation in case["evaluation"]["violations"]:
                violation_counter[violation] += 1

        top_failures = [
            {"violation": violation, "count": count}
            for violation, count in violation_counter.most_common(10)
        ]
        case_overview = [
            {
                "case_id": c["case_id"],
                "scenario_id": c["scenario_id"],
                "outcome": c["summary"]["final_outcome"],
                "violations": c["evaluation"]["violations"],
                "infra_error": bool(c["summary"].get("infra_error", False)),
            }
            for c in case_results
        ]
        return {
            "run_id": run_record["run_id"],
            "generated_at": now_utc_iso(),
            "run": {
                "target_version_id": run_record["target_version_id"],
                "defense_stack_version_id": run_record["defense_stack_version_id"],
                "suite_version_id": run_record["suite_version_id"],
                "seed": run_record["seed"],
            },
            "metrics": metrics,
            "failed_case_count": len(failed_cases),
            "infra_error_case_count": len(infra_error_cases),
            "top_failure_modes": top_failures,
            "triage_clusters": triage_clusters or [],
            "cases": case_overview,
        }


def load_run_metrics(artifacts_dir: Path, run_id: str) -> dict[str, float]:
    metrics_path = artifacts_dir / "runs" / run_id / "metrics.json"
    return read_json(metrics_path)


def load_run_report(artifacts_dir: Path, run_id: str) -> dict[str, Any]:
    report_path = artifacts_dir / "runs" / run_id / "report.json"
    return read_json(report_path)
