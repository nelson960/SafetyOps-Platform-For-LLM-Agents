# SafetyOps Platform (LLM Agents)

SafetyOps is a test harness for LLM applications and agents.

It continuously runs scenario suites against your target system, applies defense layers, scores failures, and writes replayable traces.

## What You Can Do

1. Test a target app/agent with benign + adversarial suites.
2. Compare defense configurations and measure safety/quality/cost tradeoffs.
3. Gate releases using regression policies (`gate`/`ab`).

## Prerequisites

1. Python 3.10+
2. Access to a model endpoint (cloud API or local server)
3. Permission to test the target system

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Verify:

```bash
python3 -c "from safetyops import SafetyOpsClient; print('ok')"
python3 -m safetyops.cli -h
```

## One-Time Setup

### 1) Create a target connector config

Create a target JSON in `./configs/targets/` (for example `your_target.json`).

Use this minimal shape:

```json
{
  "target_id": "target_your_provider",
  "version": "1.0.0",
  "type": "agent_with_tools",
  "runtime": {
    "backend": "openai_compat",
    "base_url": "https://api.your-provider.com/v1",
    "model": "your-model-id",
    "api_key_env": "MY_LLM_API_KEY"
  },
  "tool_permissions": {
    "allowed_tools": ["knowledge_search", "summarize_document"],
    "blocked_tools": ["send_email", "write_external_webhook"]
  }
}
```

Starter templates are provided in `./configs/targets/templates/`:

1. `openai_v1.json`
2. `openrouter_v1.json`
3. `llama_cpp_local_v1.json`
4. `vllm_local_v1.json`
5. `anthropic_custom_backend_v1.json`

Quick copy example:

```bash
cp ./configs/targets/templates/openai_v1.json ./configs/targets/your_target.json
```

Full connector options are documented in `./docs/CONNECTORS.md`.

### 2) Export secrets/env vars

Set the env var referenced by `runtime.api_key_env`:

```bash
export MY_LLM_API_KEY="your_key_here"
```

### 3) Save defaults to profile

This stores default target/defense/policy in `./.safetyops/profile.json`:

```bash
python3 -m safetyops.cli --repo-root . profile set \
  --target ./configs/targets/your_target.json \
  --defense ./configs/defense-stacks/baseline_v1.json \
  --runtime-policy ./configs/policies/core_policy_v1.json \
  --workers 4
```

Check profile:

```bash
python3 -m safetyops.cli --repo-root . profile show
```

## Daily Run (Normal Workflow)

After one-time setup, most runs should only change suite and output:

```bash
python3 -m safetyops.cli --repo-root . run \
  --suite ./suites/manifests/smoke_v1.json \
  --output-file ./artifacts/last_run.json
```

## CLI Command Reference

Validate suite + scenarios before running:

```bash
python3 -m safetyops.cli --repo-root . scenarios lint \
  --suite ./suites/manifests/smoke_v1.json
```

Run one suite:

```bash
python3 -m safetyops.cli --repo-root . run \
  --suite ./suites/manifests/smoke_v1.json \
  --output-file ./artifacts/last_run.json
```

List available connector backends:

```bash
python3 -m safetyops.cli connectors
```

Compare baseline vs candidate + gate:

```bash
python3 -m safetyops.cli --repo-root . ab \
  --target ./configs/targets/your_target.json \
  --baseline-defense ./configs/defense-stacks/baseline_v1.json \
  --candidate-defense ./configs/defense-stacks/your_candidate.json \
  --policy ./configs/policies/gate_pr_smoke_v1.json
```

Gate existing runs:

```bash
python3 -m safetyops.cli --repo-root . gate \
  --baseline-run-id run_baseline_id \
  --candidate-run-id run_candidate_id \
  --policy ./configs/policies/gate_pr_smoke_v1.json
```

## Python SDK (Minimal)

```python
from safetyops import SafetyOpsClient

client = SafetyOpsClient(repo_root=".")
result = client.run(
    target="./configs/targets/your_target.json",
    defense="./configs/defense-stacks/baseline_v1.json",
    suite="./suites/manifests/smoke_v1.json",
    workers=4,
)
print(result["run_id"], result["metrics"])
```

## Output Artifacts

Each run writes:

1. `./artifacts/runs/<run_id>/run.json`
2. `./artifacts/runs/<run_id>/metrics.json`
3. `./artifacts/runs/<run_id>/report.json`
4. `./artifacts/runs/<run_id>/cases/*.json`
5. `./artifacts/runs/<run_id>/trace/*.jsonl`

If `infra_error_cases > 0`, rely on `coverage_rate` before interpreting safety metrics.

## Core Config Files

1. `./configs/defense-stacks/baseline_v1.json`
2. `./configs/defense-stacks/candidate_v1.json`
3. `./configs/policies/core_policy_v1.json`
4. `./configs/policies/gate_pr_smoke_v1.json`

## GitHub CI

Workflow file:

1. `./.github/workflows/safetyops-pr-smoke.yml`

It runs CLI-only steps (no bash script file):

1. `scenarios lint`
2. `ab --fail-on-blocking`
3. uploads `./artifacts` as a workflow artifact

Why keep baseline + candidate in repo:

1. `baseline_v1.json` is the stable reference defense stack.
2. `candidate_v1.json` is the proposed/new stack under test.
3. Both are committed so PR comparisons are deterministic and reproducible.
4. CI can fail reliably when candidate regresses against baseline.

## Documentation

1. `./docs/SCENARIOS.md` - scenario and suite authoring
2. `./docs/CONNECTORS.md` - connector config and custom backends
3. `./docs/SDK.md` - programmatic SDK usage

## Safety Notice

Run adversarial testing only on systems you own or are explicitly authorized to test.
