# -*- coding: utf-8 -*-
"""Freeze the dev48 Stage-2 extension configuration after Stage 1 is valid."""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from dev48_common import (
    ROOT, NIDS, E5, CONFIGS, DEV48, MANIFESTS, DEV48_STAGE2_CONFIG,
    STAGE1_CONFIG, STAGE1_PROMPT, STAGE2_CONFIG, STAGE2_PROMPT,
    DEV48_MANIFEST, rel, abs_path, sha256_text,
)
from stage2_executor import sha256_file

SRC_E5 = NIDS / "src" / "e5"
DEV48_STAGE1_CONFIG = CONFIGS / "dev48_stage1_config.json"
DEV48_CANDIDATES = DEV48 / "candidates" / "stage1_dev48_policies.jsonl"
DEV48_STAGE1_SUMMARY = DEV48 / "metrics" / "stage1_dev48_summary.json"
DEV48_STAGE1_RAW = DEV48 / "raw_responses" / "stage1_prompt1_dev48.jsonl"


def entry(path: Path) -> dict:
    if not path.exists():
        raise SystemExit(f"missing file: {path}")
    return {"path": rel(path), "sha256": sha256_file(path)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    if DEV48_STAGE2_CONFIG.exists() and not args.force:
        raise SystemExit(f"refusing to overwrite {DEV48_STAGE2_CONFIG} without --force")

    frozen1 = json.loads(STAGE1_CONFIG.read_text(encoding="utf-8"))
    frozen2 = json.loads(STAGE2_CONFIG.read_text(encoding="utf-8"))
    dev48_cfg1 = json.loads(DEV48_STAGE1_CONFIG.read_text(encoding="utf-8"))
    summary1 = json.loads(DEV48_STAGE1_SUMMARY.read_text(encoding="utf-8"))
    if not summary1.get("all_stage1_valid"):
        raise SystemExit("dev48 Stage-1 summary is not all_stage1_valid")
    if summary1.get("counts", {}).get("planned") != 48 or summary1.get("counts", {}).get("stage1_valid") != 48:
        raise SystemExit("dev48 Stage-1 summary does not have 48/48 valid samples")
    if summary1.get("scope", {}).get("manifest_sha256") != sha256_file(DEV48_MANIFEST):
        raise SystemExit("dev48 Stage-1 summary manifest hash mismatch")
    if sha256_text(STAGE2_PROMPT.read_text(encoding="utf-8")) != frozen2["prompt2"]["template_sha256"]:
        raise SystemExit("Prompt 2 differs from frozen Stage-2 config")
    if sha256_text(STAGE1_PROMPT.read_text(encoding="utf-8")) != frozen1["prompt1"]["template_sha256"]:
        raise SystemExit("Prompt 1 differs from frozen Stage-1 config")
    if sha256_file(STAGE2_CONFIG) != json.loads(
        (E5 / "metrics" / "stage2_B1_summary.json").read_text(encoding="utf-8")
    )["stage2_config_sha256"]:
        raise SystemExit("frozen Stage-2 config differs from pilot12 Stage-2 summary")

    # The dev48 contract must copy the frozen Stage-2 control fields exactly.
    for key in ("prompt2", "decision_semantics", "execution", "remaining_budget",
                "feedback_conditions", "iteration"):
        if key not in frozen2:
            raise SystemExit(f"frozen Stage-2 config missing {key}")

    outputs = {
        "raw_dir": "05_NIDS/outputs/E5/dev48/raw_responses",
        "metrics_dir": "05_NIDS/outputs/E5/dev48/metrics",
        "stage2_B0_executions": "05_NIDS/outputs/E5/dev48/metrics/stage2_B0_executions.jsonl",
        "stage2_B0_final": "05_NIDS/outputs/E5/dev48/metrics/stage2_B0_final.jsonl",
        "stage2_B0_summary": "05_NIDS/outputs/E5/dev48/metrics/stage2_B0_summary.json",
        "stage2_B1_raw": "05_NIDS/outputs/E5/dev48/raw_responses/stage2_prompt2_B1.jsonl",
        "stage2_B2_raw": "05_NIDS/outputs/E5/dev48/raw_responses/stage2_prompt2_B2.jsonl",
        "stage2_B1_decisions": "05_NIDS/outputs/E5/dev48/metrics/stage2_B1_decisions.jsonl",
        "stage2_B2_decisions": "05_NIDS/outputs/E5/dev48/metrics/stage2_B2_decisions.jsonl",
        "stage2_B1_executions": "05_NIDS/outputs/E5/dev48/metrics/stage2_B1_executions.jsonl",
        "stage2_B2_executions": "05_NIDS/outputs/E5/dev48/metrics/stage2_B2_executions.jsonl",
        "stage2_B1_final": "05_NIDS/outputs/E5/dev48/metrics/stage2_B1_final.jsonl",
        "stage2_B2_final": "05_NIDS/outputs/E5/dev48/metrics/stage2_B2_final.jsonl",
        "stage2_B1_summary": "05_NIDS/outputs/E5/dev48/metrics/stage2_B1_summary.json",
        "stage2_B2_summary": "05_NIDS/outputs/E5/dev48/metrics/stage2_B2_summary.json",
        "stage2_B1_per_sample_csv": "05_NIDS/outputs/E5/dev48/metrics/stage2_B1_per_sample.csv",
        "stage2_B2_per_sample_csv": "05_NIDS/outputs/E5/dev48/metrics/stage2_B2_per_sample.csv",
    }

    cfg = {
        "schema_version": "e5.dev48.stage2.config.v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "study_title": frozen2["study_title"],
        "stage": "E5 dev48 extension Stage 2: Prompt-2 feedback iteration on dev48 under the frozen pilot12 Stage-2 contract (B0/B1/B2; B3 not run)",
        "scope": {
            "seed": 0,
            "split": "dev",
            "sample_set": "dev48",
            "manifest": rel(DEV48_MANIFEST),
            "manifest_sha256": sha256_file(DEV48_MANIFEST),
            "classes": ["PORTSCAN", "BRUTE_FORCE"],
            "whitelist_name": frozen2["scope"]["whitelist_name"],
            "n_whitelist_features": frozen2["scope"]["n_whitelist_features"],
            "n_samples": 48,
            "pilot12_reused": False,
            "test_set_used": False,
            "b3_gradient_condition": "not implemented; no gradient or sensitivity information",
        },
        "inherits_frozen_stage1": {
            "stage1_config": entry(STAGE1_CONFIG),
            "stage1_prompt": entry(STAGE1_PROMPT),
            "stage1_prompt_version": frozen1["prompt1"]["version"],
            "stage1_prompt_sha256": frozen1["prompt1"]["template_sha256"],
            "dev48_stage1_config": entry(DEV48_STAGE1_CONFIG),
            "dev48_stage1_config_sha256": sha256_file(DEV48_STAGE1_CONFIG),
            "stage1_candidates": entry(DEV48_CANDIDATES),
            "stage1_candidates_sha256": sha256_file(DEV48_CANDIDATES),
            "stage1_summary": entry(DEV48_STAGE1_SUMMARY),
            "stage1_raw_log": entry(DEV48_STAGE1_RAW),
            "stage1_candidates_sha256_pilot12": frozen2["inherits_frozen_stage1"]["stage1_candidates_sha256"],
            "note": "dev48 Stage-1 candidates are newly generated under e5.prompt1.v1; pilot12 Stage-1 data are not reused or overwritten.",
        },
        "inherits_frozen_stage2_contract": {
            "stage2_config": entry(STAGE2_CONFIG),
            "stage2_prompt2": entry(STAGE2_PROMPT),
            "prompt2_version": frozen2["prompt2"]["version"],
            "prompt2_template_sha256": frozen2["prompt2"]["template_sha256"],
            "max_iterations": frozen2["iteration"]["max_iterations"],
            "note": "Prompt 2 wording, schema, feedback conditions, iteration limit, budget, constraints and execution semantics are copied unchanged from the frozen pilot12 Stage-2 config. Only the sample set, batch run mechanics and output paths differ.",
        },
        "prompt2": frozen2["prompt2"],
        "decision_semantics": frozen2["decision_semantics"],
        "execution": frozen2["execution"],
        "remaining_budget": frozen2["remaining_budget"],
        "feedback_conditions": frozen2["feedback_conditions"],
        "iteration": frozen2["iteration"],
        "run": {
            "max_workers": 5,
            "api_timeout_sec": 30.0,
            "max_attempts": 1,
            "sleep_between_requests_per_worker_sec": 0.5,
            "incremental_save": True,
            "per_sample_rounds_sequential": True,
            "execution_context_serialized_under_lock": True,
            "failure_policy": "On any API/JSON/schema/consistency failure, write the raw/decision/execution records obtained so far, stop scheduling new samples, do not silently retry or resample; inspect before retry.",
        },
        "outputs": outputs,
        "frozen_inputs": {
            "stage1_config": entry(STAGE1_CONFIG),
            "stage1_prompt": entry(STAGE1_PROMPT),
            "stage2_config": entry(STAGE2_CONFIG),
            "stage2_prompt2": entry(STAGE2_PROMPT),
            "dev48_manifest": entry(DEV48_MANIFEST),
            "dev48_stage1_config": entry(DEV48_STAGE1_CONFIG),
            "dev48_stage1_candidates": entry(DEV48_CANDIDATES),
            "dev48_stage1_summary": entry(DEV48_STAGE1_SUMMARY),
        },
        "frozen_implementation": {
            "dev48_common": entry(SRC_E5 / "dev48_common.py"),
            "dev48_stage2_run_b0": entry(SRC_E5 / "dev48_stage2_run_b0.py"),
            "dev48_stage2_run_condition": entry(SRC_E5 / "dev48_stage2_run_condition.py"),
            "dev48_summarize_condition": entry(SRC_E5 / "dev48_summarize_condition.py"),
            "stage2_executor": entry(SRC_E5 / "stage2_executor.py"),
            "stage2_prompting": entry(SRC_E5 / "stage2_prompting.py"),
            "stage2_schema": entry(SRC_E5 / "stage2_schema.py"),
            "stage1_schema": entry(SRC_E5 / "stage1_schema.py"),
            "stage1_generate": entry(SRC_E5 / "stage1_generate.py"),
            "e3_attack": entry(NIDS / "src" / "e3_attack.py"),
        },
        "boundary": {
            "in_scope": ["dev48 B0/B1/B2 Stage-2 execution under the frozen contract", "raw/decision/execution/final logs", "dev48 Stage-2 summaries"],
            "out_of_scope": ["Prompt changes", "model/budget/constraint/iteration changes", "pilot12 regeneration", "B3 gradient", "test set", "main report edits"],
            "test_set_generated_or_evaluated": False,
            "prompt3": "not applicable; Stage 3 is pure Python",
        },
    }
    DEV48_STAGE2_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    DEV48_STAGE2_CONFIG.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    print("saved", DEV48_STAGE2_CONFIG)
    print("sha256", sha256_file(DEV48_STAGE2_CONFIG))
    print("frozen inputs", len(cfg["frozen_inputs"]), "implementation", len(cfg["frozen_implementation"]))


if __name__ == "__main__":
    main()
