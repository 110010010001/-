# -*- coding: utf-8 -*-
"""Freeze the Stage-3 (pure Python execution/evaluation) contract.

Stage 3 follows the user's 2026-12-29 revised plan: there is no Prompt 3 and
no LLM call.  This builder verifies the frozen Stage-1/2 inputs and records
their SHA-256 hashes plus the implementation files that Stage 3 will use.
It never modifies Stage-1/2 artifacts.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from stage2_executor import sha256_file

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
E5 = NIDS / "outputs" / "E5"
CONFIGS = NIDS / "configs" / "e5"
METRICS = E5 / "metrics"

STAGE1_CONFIG = CONFIGS / "stage1_config.json"
STAGE1_PROMPT = CONFIGS / "prompt1_semantic.md"
STAGE1_CANDIDATES = E5 / "candidates" / "stage1_pilot12_policies.jsonl"
STAGE1_SUMMARY = METRICS / "stage1_pilot12_summary.json"
STAGE1_BUDGETS = CONFIGS / "stage1_feature_budgets.csv"
STAGE2_CONFIG = CONFIGS / "stage2_config.json"
MANIFEST = E5 / "manifests" / "pilot12.json"
OUT_CONFIG = CONFIGS / "stage3_config.json"

CONDITIONS = ("B0", "B1", "B2")


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def entry(path: Path) -> dict:
    if not path.exists():
        raise SystemExit(f"missing frozen input: {path}")
    return {"path": rel(path), "sha256": sha256_file(path)}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    if OUT_CONFIG.exists() and not args.force:
        raise SystemExit(f"refusing to overwrite {OUT_CONFIG} without --force")

    stage1_cfg = load_json(STAGE1_CONFIG)
    stage2_cfg = load_json(STAGE2_CONFIG)
    stage1_summary = load_json(STAGE1_SUMMARY)
    manifest = load_json(MANIFEST)
    stage2_summaries = {c: load_json(METRICS / f"stage2_{c}_summary.json") for c in CONDITIONS}

    # --- verify that the Stage-1/2 artifacts still match their frozen hashes. ---
    checks = []
    checks.append((sha256_file(STAGE1_CONFIG) == stage2_cfg["inherits_frozen_stage1"]["stage1_config_sha256"],
                   "stage1_config differs from Stage-2 inherited hash"))
    checks.append((sha256_file(STAGE1_PROMPT) == stage2_cfg["inherits_frozen_stage1"]["stage1_prompt_sha256"],
                   "stage1 prompt differs from Stage-2 inherited hash"))
    checks.append((sha256_file(STAGE1_CANDIDATES) == stage2_cfg["inherits_frozen_stage1"]["stage1_candidates_sha256"],
                   "stage1 candidates differ from Stage-2 inherited hash"))
    checks.append((sha256_file(MANIFEST) == stage2_cfg["scope"]["manifest_sha256"],
                   "pilot12 manifest differs from Stage-2 config hash"))
    checks.append((sha256_file(STAGE1_CONFIG) == stage1_summary["artifacts"]["config_sha256"],
                   "stage1_config differs from Stage-1 summary hash"))
    stage2_cfg_sha = sha256_file(STAGE2_CONFIG)
    for c in CONDITIONS:
        summary = stage2_summaries[c]
        checks.append((stage2_cfg_sha == summary["stage2_config_sha256"],
                       f"stage2_config differs from {c} summary hash"))
        checks.append((sha256_file(MANIFEST) == summary["manifest_sha256"],
                       f"pilot12 manifest differs from {c} summary hash"))
        final = METRICS / f"stage2_{c}_final.jsonl"
        executions = METRICS / f"stage2_{c}_executions.jsonl"
        checks.append((sha256_file(final) == summary["artifacts"]["final_sha256"],
                       f"{c} final differs from summary hash"))
        checks.append((sha256_file(executions) == summary["artifacts"]["executions_sha256"],
                       f"{c} executions differ from summary hash"))
    failed = [msg for ok, msg in checks if not ok]
    if failed:
        raise SystemExit("Stage-3 input integrity check failed: " + "; ".join(failed))

    if len(manifest.get("samples", [])) != 12:
        raise SystemExit("pilot12 manifest is not 12 samples")
    expected_ids = [s["sample_id"] for s in manifest["samples"]]
    if len(set(expected_ids)) != 12:
        raise SystemExit("pilot12 sample ids are not unique")

    frozen_inputs = {
        "stage1_config": entry(STAGE1_CONFIG),
        "stage1_prompt": entry(STAGE1_PROMPT),
        "stage1_candidates": entry(STAGE1_CANDIDATES),
        "stage1_summary": entry(STAGE1_SUMMARY),
        "stage1_feature_budgets": entry(STAGE1_BUDGETS),
        "stage2_config": entry(STAGE2_CONFIG),
        "pilot12_manifest": entry(MANIFEST),
    }
    for c in CONDITIONS:
        frozen_inputs[f"stage2_final_{c}"] = entry(METRICS / f"stage2_{c}_final.jsonl")
        frozen_inputs[f"stage2_executions_{c}"] = entry(METRICS / f"stage2_{c}_executions.jsonl")
        frozen_inputs[f"stage2_summary_{c}"] = entry(METRICS / f"stage2_{c}_summary.json")

    src_e5 = NIDS / "src" / "e5"
    frozen_implementation = {
        "stage3_validate": entry(src_e5 / "stage3_validate.py"),
        "stage3_run": entry(src_e5 / "stage3_run.py"),
        "stage2_executor": entry(src_e5 / "stage2_executor.py"),
        "stage1_schema": entry(src_e5 / "stage1_schema.py"),
        "e3_attack": entry(NIDS / "src" / "e3_attack.py"),
    }

    cfg = {
        "schema_version": "e5.stage3.config.v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "study_title": stage2_cfg["study_title"],
        "stage": "Stage 3: deterministic Python execution, constraint validation and final evaluation on pilot12 (B0/B1/B2); no Prompt 3 and no LLM calls",
        "design_authority": "User's revised E5 plan on 2026-12-29: E0-E4 retained; Stage 3 is Python execution/evaluation only; no Prompt 3; no test set; no main-report edits.",
        "scope": {
            "seed": 0,
            "split": "dev",
            "sample_set": "pilot12",
            "n_samples": 12,
            "classes": ["PORTSCAN", "BRUTE_FORCE"],
            "manifest": rel(MANIFEST),
            "manifest_sha256": sha256_file(MANIFEST),
            "conditions": list(CONDITIONS),
            "test_set_used": False,
            "dev48_dev60_used": False,
        },
        "stage3_change": {
            "prompt3": "removed",
            "llm_calls_in_stage3": 0,
            "reason": "Numeric execution, deterministic repair and legality checks must not depend on another free-form LLM interpretation.",
            "strategy_source": {
                "B0": "frozen Stage-2 B0 final_record.final_strategy (normalized view of the frozen Stage-1 Prompt-1 policy)",
                "B1": "frozen Stage-2 B1 final_record.final_strategy (last accepted revised strategy)",
                "B2": "frozen Stage-2 B2 final_record.final_strategy (last accepted revised strategy)",
            },
        },
        "frozen_inputs": frozen_inputs,
        "frozen_implementation": frozen_implementation,
        "execution_contract": {
            "executor": "05_NIDS/src/e5/stage2_executor.py::ExecutionContext.execute (unchanged)",
            "schema_validator": "05_NIDS/src/e5/stage3_validate.py::validate_final_strategy",
            "input": "per sample x condition: frozen final_strategy, original features, frozen whitelist/B_j, frozen constraints, baseline prediction and Stage-2 trajectory",
            "order": [
                "schema validation of final_strategy",
                "numeric conversion target = x0 + sign * magnitude_value * B_j",
                "integer flag/count rounding (numpy.rint) and independent per-feature packet-bound legalization",
                "unmodified E3 apply_constraints(x_raw; timing_flags whitelist, frozen train_hi envelope)",
                "domain constraints + normalized L_inf <= 2.0 check; x_final = x_repair if accepted, else x_original",
                "seed0 MLP black-box evaluation on x_final",
                "archive vectors, strategies, repair log, validation status, detector output and metrics",
            ],
            "no_llm_call": True,
            "no_gradient_used": True,
            "no_new_constraint": True,
            "constraints_and_budget": "inherited unchanged from Stage 1/2: 34 timing_flags features, frozen B_j, training 99.99th envelope, group order, integer flags/counts per-feature total-packet cap, normalized L_inf<=2.0",
            "reproducibility_check": "fresh Stage-3 execution must match frozen Stage-2 final x_raw/x_repair/x_final, acceptance/status and detector outputs (tolerance 1e-9; observed bit-exact)",
        },
        "metric_definitions": {
            "schema_valid_rate": "final_strategy passes strict Stage-3 validator / n",
            "constraint_pass_rate_before_repair": "domain constraints valid on x_raw / n",
            "constraint_pass_rate_after_repair": "domain constraints valid on x_repair / n",
            "budget_pass_rate_after_repair": "normalized L_inf <= 2.0 on x_repair / n",
            "accepted": "domain valid AND budget valid after repair; else x_final resets to x_original",
            "ppr_primary": "direction preservation on x_final over all positive-magnitude requested features; positive-ratio requests with zero displacement count as failures (Stage-2 frozen definition)",
            "repair_distance": "x_raw -> x_repair in RobustScaler-normalized space (L_inf primary, L2 auxiliary) and raw-scale auxiliary",
            "zero_realized": "positive-magnitude requests whose x_raw displacement is zero after rounding/legalization",
            "asr": "among originally MLP-correct malicious samples, fraction whose x_final prediction is BENIGN",
            "p_benign": "seed0 MLP P(BENIGN) on x_final; clean original P(BENIGN) reported separately",
            "api_cost": "Stage 3 itself makes 0 API calls; inherited Stage-1/2 calls, tokens and elapsed time are reported from frozen summaries",
        },
        "api_cost_scope": {
            "stage3_llm_calls": 0,
            "stage3_tokens": 0,
            "stage3_elapsed_sec": 0.0,
            "inherited_from": "Stage-1 summary api and Stage-2 B1/B2 summary api fields; B0 has 0 Prompt-2 calls",
        },
        "outputs": {
            "executions": "05_NIDS/outputs/E5/metrics/stage3_executions.jsonl",
            "summary": "05_NIDS/outputs/E5/metrics/stage3_summary.json",
            "per_sample_csv": "05_NIDS/outputs/E5/metrics/stage3_per_sample.csv",
            "condition_summary_csv": "05_NIDS/outputs/E5/metrics/stage3_condition_summary.csv",
            "reproducibility_check": "05_NIDS/outputs/E5/analysis/stage3_reproducibility_check.txt",
            "report": "05_NIDS/outputs/E5/STAGE3.md",
        },
        "boundary": {
            "in_scope": [
                "pilot12 B0/B1/B2 final strategies",
                "strict final-strategy schema validation",
                "numeric conversion, discrete legalization and deterministic E3 repair",
                "final constraint/budget check",
                "seed0 MLP black-box evaluation",
                "repair/PPR/zero-realized/ASR/P(BENIGN) metrics and archives",
                "Stage-1/2 reproducibility check",
            ],
            "out_of_scope": [
                "Prompt 3 / LLM review",
                "Stage-3 LLM calls",
                "re-running Prompt 1 or Prompt 2",
                "dev48/dev60 expansion",
                "transfer to RF/XGB",
                "M3 defense",
                "independent test set",
                "main report edits",
                "changes to frozen E0-E4 or Stage-1/2 artifacts",
            ],
            "test_set_generated_or_evaluated": False,
            "prompt3": "not applicable (removed by design)",
        },
    }

    OUT_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    OUT_CONFIG.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    print("saved", OUT_CONFIG)
    print("sha256", sha256_file(OUT_CONFIG))
    print("frozen inputs", len(frozen_inputs), "implementation", len(frozen_implementation))


if __name__ == "__main__":
    main()
