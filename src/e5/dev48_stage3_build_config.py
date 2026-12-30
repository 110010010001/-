# -*- coding: utf-8 -*-
"""Freeze the dev48 Stage-3 (pure Python execution/evaluation) configuration."""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from dev48_common import (
    ROOT, NIDS, E5, CONFIGS, DEV48, MANIFESTS, DEV48_STAGE3_CONFIG,
    STAGE1_CONFIG, STAGE1_PROMPT, STAGE2_CONFIG, STAGE2_PROMPT,
    DEV48_MANIFEST, rel,
)
from stage2_executor import sha256_file

SRC_E5 = NIDS / "src" / "e5"
DEV48_METRICS = DEV48 / "metrics"
CONDITIONS = ("B0", "B1", "B2")


def entry(path: Path) -> dict:
    if not path.exists():
        raise SystemExit(f"missing file: {path}")
    return {"path": rel(path), "sha256": sha256_file(path)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    if DEV48_STAGE3_CONFIG.exists() and not args.force:
        raise SystemExit(f"refusing to overwrite {DEV48_STAGE3_CONFIG} without --force")

    manifest = json.loads(DEV48_MANIFEST.read_text(encoding="utf-8"))
    if manifest.get("name") != "dev48" or len(manifest["samples"]) != 48:
        raise SystemExit("dev48 manifest scope mismatch")
    stage1_summary = json.loads((DEV48_METRICS / "stage1_dev48_summary.json").read_text(encoding="utf-8"))
    if not stage1_summary.get("all_stage1_valid"):
        raise SystemExit("dev48 Stage-1 summary is not all_stage1_valid")

    frozen_inputs = {
        "dev48_manifest": entry(DEV48_MANIFEST),
        "stage1_config": entry(STAGE1_CONFIG),
        "stage1_prompt": entry(STAGE1_PROMPT),
        "stage2_config": entry(STAGE2_CONFIG),
        "stage2_prompt2": entry(STAGE2_PROMPT),
        "stage1_candidates": entry(DEV48 / "candidates" / "stage1_dev48_policies.jsonl"),
        "stage1_summary": entry(DEV48_METRICS / "stage1_dev48_summary.json"),
    }
    for c in CONDITIONS:
        for kind, suffix in (("final", "final.jsonl"), ("executions", "executions.jsonl"), ("summary", "summary.json")):
            path = DEV48_METRICS / f"stage2_{c}_{suffix}"
            frozen_inputs[f"stage2_{kind}_{c}"] = entry(path)
    frozen_implementation = {
        "dev48_common": entry(SRC_E5 / "dev48_common.py"),
        "dev48_stage3_run": entry(SRC_E5 / "dev48_stage3_run.py"),
        "stage3_run_helpers": entry(SRC_E5 / "stage3_run.py"),
        "stage3_validate": entry(SRC_E5 / "stage3_validate.py"),
        "stage2_executor": entry(SRC_E5 / "stage2_executor.py"),
        "stage1_schema": entry(SRC_E5 / "stage1_schema.py"),
        "e3_attack": entry(NIDS / "src" / "e3_attack.py"),
    }
    outputs = {
        "executions": "05_NIDS/outputs/E5/dev48/metrics/stage3_executions.jsonl",
        "summary": "05_NIDS/outputs/E5/dev48/metrics/stage3_summary.json",
        "per_sample_csv": "05_NIDS/outputs/E5/dev48/metrics/stage3_per_sample.csv",
        "condition_summary_csv": "05_NIDS/outputs/E5/dev48/metrics/stage3_condition_summary.csv",
        "reproducibility_check": "05_NIDS/outputs/E5/dev48/analysis/stage3_reproducibility_check.txt",
        "report": "05_NIDS/outputs/E5/dev48/STAGE3_DEV48.md",
    }
    cfg = {
        "schema_version": "e5.dev48.stage3.config.v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "study_title": "大语言模型引导的网络攻击流量变体生成与入侵检测鲁棒性研究",
        "stage": "Stage 3 (dev48): deterministic Python execution, constraint validation and final evaluation; no Prompt 3 and no LLM calls",
        "design_authority": "User's dev48 extension plan: pilot12 and dev48 are reported separately; no test set; frozen pilot12 and E0-E4 untouched.",
        "scope": {
            "seed": 0,
            "split": "dev",
            "sample_set": "dev48",
            "n_samples": 48,
            "classes": ["PORTSCAN", "BRUTE_FORCE"],
            "manifest": rel(DEV48_MANIFEST),
            "manifest_sha256": sha256_file(DEV48_MANIFEST),
            "conditions": list(CONDITIONS),
            "pilot12_reused": False,
            "pilot12_reported_separately": True,
            "test_set_used": False,
        },
        "stage3_change": {
            "prompt3": "removed",
            "llm_calls_in_stage3": 0,
            "strategy_source": {
                "B0": "dev48 Stage-2 B0 final_record.final_strategy",
                "B1": "dev48 Stage-2 B1 final_record.final_strategy",
                "B2": "dev48 Stage-2 B2 final_record.final_strategy",
            },
        },
        "frozen_inputs": frozen_inputs,
        "frozen_implementation": frozen_implementation,
        "execution_contract": {
            "executor": "05_NIDS/src/e5/stage2_executor.py::ExecutionContext.execute (unchanged)",
            "schema_validator": "05_NIDS/src/e5/stage3_validate.py::validate_final_strategy",
            "reproducibility": "fresh Stage-3 execution must match dev48 Stage-2 final x_raw/x_repair/x_final, accepted/status and detector outputs; tolerance 1e-9",
            "no_llm_call": True,
            "no_gradient_used": True,
            "no_new_constraint": True,
            "constraints_and_budget": "inherited unchanged: 34 timing_flags, frozen B_j, training 99.99th envelope, group order, integer flags/counts per-feature packet cap, normalized L_inf <= 2.0",
            "note": "dev48 Stage-2 includes documented terminal failures; Stage-3 evaluates each sample's frozen final_record endpoint with last-executed-state semantics.",
        },
        "metrics": {
            "asr": "among originally MLP-correct malicious samples, fraction whose x_final is predicted BENIGN",
            "p_benign": "seed0 MLP P(BENIGN) on final x_final; clean before and final after reported separately",
            "ppr": "frozen Stage-2 definition; zero-realized positive requests count as failures",
            "zero_realized": "positive-magnitude requests with zero x_raw displacement after rounding/legalization",
            "repair_distance": "x_raw -> x_repair RobustScaler-normalized L_inf primary, L2 auxiliary",
            "api_cost": "Stage 3 makes 0 API calls; inherited dev48 Stage-1/2 calls/tokens/elapsed reported",
        },
        "outputs": outputs,
        "boundary": {
            "in_scope": ["dev48 B0/B1/B2 final strategies", "schema validation", "deterministic numeric execution and E3 repair", "seed0 MLP evaluation", "repair/PPR/zero-realized/ASR/P(BENIGN) metrics", "Stage-2 reproducibility and summary crosscheck"],
            "out_of_scope": ["Prompt 3", "Stage-3 LLM calls", "re-running Prompt 1/2", "changing prompts/model/budget/constraints/iterations", "pilot12 regeneration or merge claim", "test set", "main report edits", "E0-E4 changes"],
            "test_set_generated_or_evaluated": False,
        },
    }
    DEV48_STAGE3_CONFIG.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    print("saved", DEV48_STAGE3_CONFIG)
    print("sha256", sha256_file(DEV48_STAGE3_CONFIG))
    print("frozen inputs", len(frozen_inputs), "implementation", len(frozen_implementation))


if __name__ == "__main__":
    main()
