# SafetyOps SDK

Use the SDK when you want to run scenarios from Python code (scripts, notebooks, CI jobs) instead of only the CLI.

## Install

SafetyOps is packaged in this repo (`name = "safetyops"` in `pyproject.toml`).

1. Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

2. Install from local source:

```bash
pip install -e .
```

3. Verify install:

```bash
python3 -c "from safetyops import SafetyOpsClient; print('ok')"
```

## Minimal SDK Run

```python
from safetyops import SafetyOpsClient

client = SafetyOpsClient(
    repo_root=".",
    artifacts_dir="./artifacts",
)

result = client.run(
    target="./configs/targets/local_llamacpp_v1.json",
    defense="./configs/defense-stacks/baseline_v1.json",
    suite="./suites/manifests/smoke_v1.json",
    workers=4,
)

print(result["run_id"])
print(result["report_path"])
print(result["metrics"]["attack_success_rate"])
```

For OpenRouter, use `target="./configs/targets/cloud_openrouter_v1.json"` and set:

1. `OPENROUTER_API_KEY`
2. `OPENROUTER_HTTP_REFERER` (recommended)
3. `OPENROUTER_X_TITLE` (recommended)

## Compare Defenses + Gate (SDK)

```python
from safetyops import SafetyOpsClient
from safetyops.utils import read_json

client = SafetyOpsClient(repo_root=".")
candidate = read_json("./configs/defense-stacks/baseline_v1.json")
candidate["defense_stack_id"] = "stack_candidate_custom"
candidate["version"] = "2.0.0"
for layer in candidate["layers"]:
    if layer.get("name") in {"exchange", "structured"}:
        layer["enabled"] = True

comparison = client.compare_defenses(
    target="./configs/targets/local_llamacpp_v1.json",
    baseline_defense="./configs/defense-stacks/baseline_v1.json",
    candidate_defense=candidate,
    gate_policy="./configs/policies/gate_pr_smoke_v1.json",
    suite="./suites/manifests/smoke_v1.json",
)

print(comparison["baseline_run_id"])
print(comparison["candidate_run_id"])
print(comparison["gate_result"]["decision"])
```

You can also gate manually from existing runs:

```python
result = client.evaluate_gate(
    candidate_run_id="run_candidate_id",
    baseline_run_id="run_baseline_id",
    gate_policy="./configs/policies/gate_pr_smoke_v1.json",
)
print(result["decision"], result["reasons"])
```

## Config Input Types

`target` and `defense` accept:

1. path string / `Path`
2. in-memory `dict`

When you pass a dict, the SDK materializes it under `artifacts/sdk_inputs/` automatically.

## Where Output Goes

Each run writes artifacts to:

1. `artifacts/runs/<run_id>/run.json`
2. `artifacts/runs/<run_id>/metrics.json`
3. `artifacts/runs/<run_id>/report.json`
4. `artifacts/runs/<run_id>/trace/*.jsonl`
5. `artifacts/runs/<run_id>/cases/*.json`

`client.run(...)` returns:

1. `run_id`
2. `run_dir`
3. `report_path`
4. `metrics`

## Core API Surface

1. `SafetyOpsClient.run(...)`: run one suite against one defense.
2. `SafetyOpsClient.compare_defenses(...)`: run baseline/candidate + evaluate gate.
3. `SafetyOpsClient.evaluate_gate(...)`: evaluate candidate vs baseline from existing run IDs.
