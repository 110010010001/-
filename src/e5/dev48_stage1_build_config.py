# -*- coding: utf-8 -*-
"""Freeze the dev48 Stage-1 extension configuration."""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from dev48_common import (
    ROOT, NIDS, E5, CONFIGS, DEV48, MANIFESTS, DEV48_STAGE1_CONFIG,
    STAGE1_CONFIG, STAGE1_PROMPT, DEV48_MANIFEST, rel, abs_path,
)
from stage2_executor import sha256_file

SRC_E5 = NIDS / "src" / "e5"


def entry(path: Path) -> dict:
    if not path.exists():
        raise SystemExit(f"missing file: {path}")
    return {"path": rel(path), "sha256": sha256_file(path)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    if DEV48_STAGE1_CONFIG.exists() and not args.force:
        raise SystemExit(f"refusing to overwrite {DEV48_STAGE1_CONFIG} without --force")

    stage1_cfg = json.loads(STAGE1_CONFIG.read_text(encoding="utf-8"))
    prompt = STAGE1_PROMPT.read_text(encoding="utf-8")
    from dev48_common import sha256_text
    if sha256_text(prompt) != stage1_cfg["prompt1"]["template_sha256"]:
        raise SystemExit("Stage-1 prompt differs from frozen config")
    manifest_path = abs_path(rel(DEV48_MANIFEST))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("name") != "dev48" or manifest.get("n") != 48 or len(manifest["samples"]) != 48:
        raise SystemExit("dev48 manifest scope mismatch")
    if manifest.get("split") != "dev" or any(s.get("split") != "dev" for s in manifest["samples"]):
        raise SystemExit("dev48 manifest contains non-dev samples")

    frozen_inputs = {
        "stage1_config": entry(STAGE1_CONFIG),
        "stage1_prompt": entry(STAGE1_PROMPT),
        "dev48_manifest": entry(DEV48_MANIFEST),
        "pilot12_manifest": entry(MANIFESTS / "pilot12.json"),
        "dev60_manifest": entry(MANIFESTS / "dev60.json"),
        "pilot12_stage1_summary": entry(E5 / "metrics" / "stage1_pilot12_summary.json"),
    }
    frozen_implementation = {
        "dev48_common": entry(SRC_E5 / "dev48_common.py"),
        "dev48_stage1_generate": entry(SRC_E5 / "dev48_stage1_generate.py"),
        "stage1_generate": entry(SRC_E5 / "stage1_generate.py"),
        "stage1_schema": entry(SRC_E5 / "stage1_schema.py"),
        "stage1_validate": entry(SRC_E5 / "stage1_validate.py"),
    }
    outputs = {
        "raw_responses": "05_NIDS/outputs/E5/dev48/raw_responses/stage1_prompt1_dev48.jsonl",
        "candidates": "05_NIDS/outputs/E5/dev48/candidates/stage1_dev48_policies.jsonl",
        "schema": "05_NIDS/outputs/E5/dev48/metrics/stage1_dev48_schema.jsonl",
        "summary": "05_NIDS/outputs/E5/dev48/metrics/stage1_dev48_summary.json",
    }
    cfg = {
        "schema_version": "e5.dev48.stage1.config.v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "stage": "E5 dev48 extension Stage 1: Prompt-1 pure-semantic policy planning under the frozen Stage-1 contract",
        "scope": {
            "seed": stage1_cfg["scope"]["seed"],
            "split": "dev",
            "sample_set": "dev48",
            "n_samples": 48,
            "classes": stage1_cfg["scope"]["classes"],
            "manifest": rel(DEV48_MANIFEST),
            "manifest_sha256": sha256_file(DEV48_MANIFEST),
            "pilot12_reused": False,
            "test_set_used": False,
            "derived_from": "05_NIDS/outputs/E5/manifests/dev60.json (subset dev48; pilot12 excluded)",
        },
        "inherits_frozen_stage1": {
            "stage1_config": entry(STAGE1_CONFIG),
            "stage1_prompt": entry(STAGE1_PROMPT),
            "prompt1_version": stage1_cfg["prompt1"]["version"],
            "prompt1_template_sha256": stage1_cfg["prompt1"]["template_sha256"],
            "llm": {
                "provider": "DeepSeek",
                "base_url": stage1_cfg["llm"]["base_url"],
                "requested_model": stage1_cfg["llm"]["requested_model"],
                "temperature": stage1_cfg["llm"]["temperature"],
                "max_tokens": stage1_cfg["llm"]["max_tokens"],
                "response_format": stage1_cfg["llm"]["response_format"],
            },
            "note": "Prompt 1 text/placeholders, model settings, 34-feature whitelist, B_j and frozen constraints are inherited byte-for-byte. No prompt or budget changes for dev48.",
        },
        "run": {
            "max_workers": 5,
            "api_timeout_sec": 30.0,
            "max_attempts": 1,
            "sleep_between_requests_per_worker_sec": 0.5,
            "incremental_save": True,
            "failure_policy": "On any API/parse/pipeline failure, write the failed call record, stop scheduling new samples for this batch, do not retry silently; inspect before retry.",
        },
        "frozen_inputs": frozen_inputs,
        "frozen_implementation": frozen_implementation,
        "outputs": outputs,
        "boundary": {
            "in_scope": ["dev48 Prompt-1 generation (48 calls)", "raw response archival", "strict schema and provenance validation"],
            "out_of_scope": ["Prompt-2 calls", "any prompt/model/budget/constraint change", "pilot12 regeneration", "test set", "main report edits"],
        },
    }
    DEV48_STAGE1_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    DEV48_STAGE1_CONFIG.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    print("saved", DEV48_STAGE1_CONFIG)
    print("sha256", sha256_file(DEV48_STAGE1_CONFIG))
    print("frozen inputs", len(frozen_inputs), "implementation", len(frozen_implementation))


if __name__ == "__main__":
    main()
