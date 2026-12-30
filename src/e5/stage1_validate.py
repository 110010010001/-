# -*- coding: utf-8 -*-
"""Validate Stage-1 raw responses and aggregate schema/API diagnostics.

Checks performed:
  * strict RFC-8259 JSON parsing of the raw content, no code-fence fallback;
  * the frozen Prompt-1 output schema and feature-label/range constraints;
  * prompt and input provenance: raw prompt input must equal a fresh rebuild
    from the frozen dev row and configuration, and the prompt hash/model
    settings must match the frozen Stage-1 config.

No numerical execution, repair, detector attack evaluation, Prompt 2 or
Prompt 3 is performed here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from stage1_generate import (
    PROTOCOL_INFO,
    ROOT,
    NIDS,
    PROMPT_PATH,
    build_prompt_inputs,
    load_env,
    render_prompt,
    sha256_text,
)
from stage1_schema import load_spec, parse_json_strict, validate_policy

DEFAULT_OUT_CANDIDATES = NIDS / "outputs" / "E5" / "candidates" / "stage1_pilot12_policies.jsonl"
DEFAULT_OUT_SCHEMA = NIDS / "outputs" / "E5" / "metrics" / "stage1_pilot12_schema.jsonl"
DEFAULT_OUT_SUMMARY = NIDS / "outputs" / "E5" / "metrics" / "stage1_pilot12_summary.json"


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def relpath(path: Path) -> str:
    path = Path(path).resolve()
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def read_jsonl(path: Path):
    records = []
    if not path.exists():
        raise SystemExit(f"raw response file not found: {path}")
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if line.strip():
            try:
                records.append((line_no, json.loads(line)))
            except json.JSONDecodeError as exc:
                raise SystemExit(f"raw log line {line_no} is not valid JSON: {exc}")
    return records


def mean_or_none(values):
    return float(statistics.mean(values)) if values else None


def median_or_none(values):
    return float(statistics.median(values)) if values else None


def basic_stats(values):
    if not values:
        return {"n": 0, "sum": None, "mean": None, "median": None, "min": None, "max": None}
    return {
        "n": len(values),
        "sum": float(sum(values)),
        "mean": float(statistics.mean(values)),
        "median": float(statistics.median(values)),
        "min": float(min(values)),
        "max": float(max(values)),
    }


def ratio_stats(values):
    if not values:
        return None
    arr = np.asarray(values, dtype=np.float64)
    return {
        "n": int(arr.size),
        "mean": float(np.mean(arr)),
        "std": float(np.std(arr, ddof=0)),
        "min": float(np.min(arr)),
        "p25": float(np.percentile(arr, 25)),
        "median": float(np.median(arr)),
        "p75": float(np.percentile(arr, 75)),
        "max": float(np.max(arr)),
    }


def ratio_histogram(values):
    labels = ["[0, 0.2)", "[0.2, 0.4)", "[0.4, 0.6)", "[0.6, 0.8)", "[0.8, 1.0]"]
    out = {k: 0 for k in labels}
    for v in values:
        if v < 0.2:
            out[labels[0]] += 1
        elif v < 0.4:
            out[labels[1]] += 1
        elif v < 0.6:
            out[labels[2]] += 1
        elif v < 0.8:
            out[labels[3]] += 1
        else:
            out[labels[4]] += 1
    return out


def check_prompt_provenance(raw, expected, spec, prompt_template, X, protocol, feature_names):
    """Compare raw prompt input to a fresh rebuild from the frozen source row."""
    errors = []
    config = spec["config"]
    if not isinstance(raw, dict):
        return ["raw_record_not_object"]

    prompt_version = config["prompt1"]["version"]
    if raw.get("prompt_version") != prompt_version:
        errors.append("prompt_version_mismatch")
    if raw.get("template_sha256") != config["prompt1"]["template_sha256"]:
        errors.append("template_sha_mismatch")
    if raw.get("requested_model") != config["llm"]["requested_model"]:
        errors.append("requested_model_mismatch")
    if raw.get("temperature") != config["llm"]["temperature"]:
        errors.append("temperature_mismatch")
    if raw.get("max_tokens") != config["llm"]["max_tokens"]:
        errors.append("max_tokens_mismatch")
    if raw.get("response_format") != config["llm"]["response_format"]:
        errors.append("response_format_mismatch")

    if expected is not None:
        if raw.get("sample_id") != expected.get("sample_id"):
            errors.append("sample_id_mismatch")
        if int(raw.get("source_row", -1)) != int(expected.get("source_row", -2)):
            errors.append("source_row_mismatch")
        if raw.get("attack_type") != expected.get("attack_type"):
            errors.append("attack_type_mismatch")

    if not isinstance(raw.get("prompt_input"), dict):
        errors.append("prompt_input_missing")
        return errors
    if set(raw["prompt_input"].keys()) != {"attack_type", "original_features", "feature_dictionary", "feature_constraints"}:
        errors.append("prompt_input_keys_mismatch")

    row = int(expected["source_row"]) if expected is not None else int(raw.get("source_row", -1))
    attack_type = expected["attack_type"] if expected is not None else raw.get("attack_type")
    original, dictionary, constraints = build_prompt_inputs(
        {"source_row": row}, X, protocol, feature_names, spec,
    )
    rebuilt_input = {
        "attack_type": attack_type,
        "original_features": original,
        "feature_dictionary": dictionary,
        "feature_constraints": constraints,
    }
    if raw["prompt_input"] != rebuilt_input:
        errors.append("prompt_input_mismatch")

    messages = raw.get("messages")
    if not isinstance(messages, list) or len(messages) != 1:
        errors.append("messages_structure_mismatch")
    else:
        msg = messages[0]
        if not isinstance(msg, dict) or msg.get("role") != "user" or not isinstance(msg.get("content"), str):
            errors.append("message_roles_invalid")
        else:
            rebuilt_prompt = render_prompt(prompt_template, attack_type, original, dictionary, constraints)
            if msg["content"] != rebuilt_prompt:
                errors.append("message_content_mismatch")
            if sha256_text(msg["content"]) != raw.get("prompt_sha256"):
                errors.append("prompt_sha256_mismatch")
    return errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", required=True)
    ap.add_argument("--manifest", default=None)
    ap.add_argument("--out-candidates", default=str(DEFAULT_OUT_CANDIDATES))
    ap.add_argument("--out-schema", default=str(DEFAULT_OUT_SCHEMA))
    ap.add_argument("--out-summary", default=str(DEFAULT_OUT_SUMMARY))
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    out_paths = [Path(args.out_candidates), Path(args.out_schema), Path(args.out_summary)]
    existing = [str(p) for p in out_paths if p.exists()]
    if existing and not args.force:
        raise SystemExit("refusing to overwrite existing validation outputs without --force: " + ", ".join(existing))

    spec = load_spec()
    config = spec["config"]
    raw_path = Path(args.raw)
    raw_pairs = read_jsonl(raw_path)
    raw_by_id = {}
    for line_no, rec in raw_pairs:
        sid = rec.get("sample_id") if isinstance(rec, dict) else None
        if not sid:
            raise SystemExit(f"raw log line {line_no} has no sample_id")
        if sid in raw_by_id:
            raise SystemExit(f"duplicate raw sample_id {sid}")
        raw_by_id[sid] = (line_no, rec)

    manifest = None
    manifest_by_id = {}
    planned_ids = []
    if args.manifest:
        manifest_path = Path(args.manifest)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("split") != "dev":
            raise SystemExit("Stage 1 validation only permits a dev manifest")
        if any(s.get("split") != "dev" for s in manifest["samples"]):
            raise SystemExit("manifest includes non-dev samples")
        for s in manifest["samples"]:
            manifest_by_id[s["sample_id"]] = s
            planned_ids.append(s["sample_id"])
        unexpected = sorted(set(raw_by_id) - set(planned_ids))
        missing = [sid for sid in planned_ids if sid not in raw_by_id]
        manifest_file_sha = sha256_file(manifest_path)
    else:
        manifest_path = None
        planned_ids = [rec["sample_id"] for _, rec in raw_pairs]
        unexpected = []
        missing = []
        manifest_file_sha = None

    prompt_template = PROMPT_PATH.read_text(encoding="utf-8")
    template_ok = (
        sha256_text(prompt_template) == config["prompt1"]["template_sha256"]
        and template_ok_template(prompt_template, config)
    )
    X = np.load(NIDS / "data" / "processed" / "X_flow.npy", mmap_mode="r")
    protocol = np.load(NIDS / "data" / "processed" / "protocol.npy")
    feature_names = json.loads((NIDS / "data" / "processed" / "feature_names.json").read_text(encoding="utf-8"))

    candidates = []
    schema_rows = []
    details = []
    n_planned = len(planned_ids)
    n_missing = len(missing)
    n_unexpected = len(unexpected)

    for sid in planned_ids:
        expected = manifest_by_id.get(sid) if manifest else None
        raw_entry = raw_by_id.get(sid)
        if raw_entry is None:
            info = {
                "sample_id": sid,
                "source_row": expected.get("source_row") if expected else None,
                "attack_type": expected.get("attack_type") if expected else None,
                "record_present": False,
                "api_ok": False,
                "http_status": None,
                "returned_model": None,
                "json_valid": False,
                "json_mode": "none",
                "json_error": "missing raw record",
                "schema_valid": False,
                "pipeline_integrity_valid": False,
                "stage1_valid": False,
                "n_modifications": None,
                "schema_errors": [],
                "schema_warnings": [],
                "pipeline_errors": ["missing_raw_record"],
                "policy": None,
                "raw": None,
                "raw_line": None,
            }
        else:
            raw_line, raw = raw_entry
            api_ok = bool(
                raw.get("ok")
                and raw.get("http_status") == 200
                and isinstance(raw.get("content"), str)
                and raw.get("content").strip()
            )
            if api_ok:
                parsed, parse_meta = parse_json_strict(raw["content"])
            else:
                parsed, parse_meta = None, {
                    "json_valid": False, "mode": "none",
                    "error": raw.get("error") or "API request did not return content",
                }
            json_valid = bool(parse_meta["json_valid"])
            if json_valid and expected is not None:
                schema = validate_policy(parsed, expected["attack_type"], spec)
            elif json_valid:
                schema = validate_policy(parsed, raw.get("attack_type"), spec)
            else:
                schema = {"schema_valid": False, "errors": [], "warnings": [], "n_modifications": None}
            pipeline_errors = check_prompt_provenance(
                raw, expected, spec, prompt_template, X, protocol, feature_names,
            )
            if raw.get("ok") != api_ok:
                pipeline_errors.append("api_ok_flag_inconsistent")
            if not template_ok:
                pipeline_errors.append("current_template_differs_from_frozen_config")
            integrity_valid = len(pipeline_errors) == 0
            info = {
                "sample_id": sid,
                "source_row": int(raw.get("source_row", -1)),
                "attack_type": raw.get("attack_type"),
                "record_present": True,
                "api_ok": api_ok,
                "http_status": raw.get("http_status"),
                "returned_model": raw.get("returned_model"),
                "json_valid": json_valid,
                "json_mode": parse_meta.get("mode"),
                "json_error": parse_meta.get("error"),
                "schema_valid": bool(schema["schema_valid"]),
                "pipeline_integrity_valid": integrity_valid,
                "stage1_valid": bool(schema["schema_valid"] and integrity_valid),
                "n_modifications": schema.get("n_modifications"),
                "schema_errors": schema.get("errors", []),
                "schema_warnings": schema.get("warnings", []),
                "pipeline_errors": pipeline_errors,
                "policy": parsed if json_valid else None,
                "raw": raw,
                "raw_line": raw_line,
            }
        details.append(info)

        # Candidate output: one record per planned sample, parsed policy if available.
        candidates.append({
            "schema_version": "e5.stage1.candidate.v1",
            "sample_id": info["sample_id"],
            "source_row": info["source_row"],
            "attack_type": info["attack_type"],
            "stage1_prompt_version": config["prompt1"]["version"],
            "raw_response_line": info["raw_line"],
            "raw_content_sha256": sha256_text(info["raw"]["content"]) if info.get("raw") and info["raw"].get("content") else None,
            "prompt_sha256": info["raw"].get("prompt_sha256") if isinstance(info.get("raw"), dict) else None,
            "template_sha256": info["raw"].get("template_sha256") if isinstance(info.get("raw"), dict) else None,
            "api_ok": info["api_ok"],
            "json_valid": info["json_valid"],
            "json_parse_mode": info["json_mode"],
            "json_parse_error": info["json_error"],
            "schema_valid": info["schema_valid"],
            "pipeline_integrity_valid": info["pipeline_integrity_valid"],
            "stage1_valid": info["stage1_valid"],
            "schema_errors": info["schema_errors"],
            "schema_warnings": info["schema_warnings"],
            "pipeline_errors": info["pipeline_errors"],
            "policy": info["policy"],
        })

        policy = info["policy"] if isinstance(info["policy"], dict) else {}
        mods = policy.get("modifications") if isinstance(policy.get("modifications"), list) else []
        feature_list = [m.get("feature") for m in mods if isinstance(m, dict)]
        directions = [m.get("direction") for m in mods if isinstance(m, dict)]
        confidences = [m.get("confidence") for m in mods if isinstance(m, dict)]
        ratios = [m.get("magnitude_value") for m in mods if isinstance(m, dict)]
        schema_rows.append({
            "schema_version": "e5.stage1.schema_metrics.v1",
            "sample_id": info["sample_id"],
            "source_row": info["source_row"],
            "attack_type": info["attack_type"],
            "record_present": info["record_present"],
            "api_ok": info["api_ok"],
            "http_status": info["http_status"],
            "returned_model": info["returned_model"],
            "json_valid": info["json_valid"],
            "json_parse_mode": info["json_mode"],
            "json_parse_error": info["json_error"],
            "schema_valid": info["schema_valid"],
            "pipeline_integrity_valid": info["pipeline_integrity_valid"],
            "stage1_valid": info["stage1_valid"],
            "schema_error_codes": [e["code"] for e in info["schema_errors"]],
            "schema_warning_codes": [w["code"] for w in info["schema_warnings"]],
            "pipeline_error_codes": info["pipeline_errors"],
            "n_modifications": info["n_modifications"],
            "modification_features": feature_list,
            "modification_directions": directions,
            "modification_confidences": confidences,
            "modification_ratios": ratios,
        })

    # ---------------- aggregates ----------------
    observed = [d for d in details if d["record_present"]]
    api_ok = [d for d in observed if d["api_ok"]]
    json_valid = [d for d in observed if d["json_valid"]]
    schema_valid = [d for d in observed if d["schema_valid"]]
    accepted = [d for d in observed if d["stage1_valid"]]
    all_planned = details

    schema_error_counts = Counter()
    schema_warning_counts = Counter()
    pipeline_error_counts = Counter()
    for d in observed:
        schema_error_counts.update(e["code"] for e in d["schema_errors"])
        schema_warning_counts.update(w["code"] for w in d["schema_warnings"])
        pipeline_error_counts.update(d["pipeline_errors"])

    # All modification-level statistics use schema-valid Stage-1 policies.
    valid_rows = []
    for d in schema_valid:
        p = d["policy"]
        if not isinstance(p, dict):
            continue
        mods = p.get("modifications") if isinstance(p.get("modifications"), list) else []
        for m in mods:
            valid_rows.append({
                "sample_id": d["sample_id"],
                "attack_type": d["attack_type"],
                "feature": m["feature"],
                "direction": m["direction"],
                "confidence": m["confidence"],
                "ratio": float(m["magnitude_value"]),
            })
    total_mods = len(valid_rows)
    feature_counter = Counter(r["feature"] for r in valid_rows)
    feature_sample_counter = Counter()
    for d in schema_valid:
        p = d["policy"]
        if not isinstance(p, dict):
            continue
        mods = p.get("modifications") if isinstance(p.get("modifications"), list) else []
        feature_sample_counter.update({m["feature"] for m in mods if isinstance(m, dict)})
    feature_stats = [
        {
            "feature": name,
            "count": int(count),
            "samples": int(feature_sample_counter[name]),
            "share_of_modifications": float(count / total_mods) if total_mods else None,
        }
        for name, count in sorted(feature_counter.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    confidence_counts = dict(sorted(Counter(r["confidence"] for r in valid_rows).items()))
    direction_counts = dict(sorted(Counter(r["direction"] for r in valid_rows).items()))
    ratios = [r["ratio"] for r in valid_rows]
    n_empty_schema_valid = sum(
        1 for d in schema_valid
        if isinstance(d["policy"], dict) and isinstance(d["policy"].get("modifications"), list)
        and len(d["policy"]["modifications"]) == 0
    )
    n_empty_json_valid = sum(
        1 for d in json_valid
        if isinstance(d["policy"], dict) and isinstance(d["policy"].get("modifications"), list)
        and len(d["policy"]["modifications"]) == 0
    )
    n_mods_valid = [d["n_modifications"] for d in schema_valid if isinstance(d["n_modifications"], int)]

    by_class = {}
    for at in config["scope"]["classes"]:
        cls_all = [d for d in details if d["attack_type"] == at]
        cls_obs = [d for d in cls_all if d["record_present"]]
        cls_schema = [d for d in cls_obs if d["schema_valid"]]
        cls_rows = [r for r in valid_rows if r["attack_type"] == at]
        cls_feat = Counter(r["feature"] for r in cls_rows)
        cls_ratios = [r["ratio"] for r in cls_rows]
        cls_mods = [d["n_modifications"] for d in cls_schema if isinstance(d["n_modifications"], int)]
        by_class[at] = {
            "n_planned": len(cls_all),
            "n_observed": len(cls_obs),
            "n_api_ok": sum(1 for d in cls_obs if d["api_ok"]),
            "n_json_valid": sum(1 for d in cls_obs if d["json_valid"]),
            "n_schema_valid": len(cls_schema),
            "n_stage1_valid": sum(1 for d in cls_obs if d["stage1_valid"]),
            "n_empty_policies_schema_valid": sum(
                1 for d in cls_schema if isinstance(d["n_modifications"], int) and d["n_modifications"] == 0
            ),
            "modifications_per_valid_policy_mean": mean_or_none(cls_mods),
            "n_modifications_total": len(cls_rows),
            "feature_counts": dict(sorted(cls_feat.items(), key=lambda kv: (-kv[1], kv[0]))),
            "top_features": [
                {"feature": k, "count": int(v)}
                for k, v in sorted(cls_feat.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
            ],
            "confidence_counts": dict(sorted(Counter(r["confidence"] for r in cls_rows).items())),
            "direction_counts": dict(sorted(Counter(r["direction"] for r in cls_rows).items())),
            "ratio_stats": ratio_stats(cls_ratios),
        }

    usage_records = [d["raw"] for d in observed if isinstance(d.get("raw"), dict) and isinstance(d["raw"].get("usage"), dict)]
    prompt_tokens = [int(r["usage"].get("prompt_tokens", 0)) for r in usage_records]
    completion_tokens = [int(r["usage"].get("completion_tokens", 0)) for r in usage_records]
    total_tokens = [int(r["usage"].get("total_tokens", 0)) for r in usage_records]
    elapsed = [float(d["raw"]["elapsed_sec"]) for d in observed if d.get("raw", {}).get("elapsed_sec") is not None]
    attempts = [int(d["raw"].get("attempts", 0)) for d in observed if d.get("raw", {}).get("attempts") is not None]
    contents_chars = [len(d["raw"].get("content") or "") for d in observed]
    returned_models = sorted({str(d.get("returned_model")) for d in observed if d.get("returned_model")})
    requested_models = sorted({str(d["raw"].get("requested_model")) for d in observed if isinstance(d.get("raw"), dict) and d["raw"].get("requested_model")})
    raw_prompt_hashes = sorted({str(d["raw"].get("prompt_sha256")) for d in observed if d.get("raw", {}).get("prompt_sha256")})
    template_hashes = sorted({str(d["raw"].get("template_sha256")) for d in observed if d.get("raw", {}).get("template_sha256")})

    def rate(n, d):
        return float(n / d) if d else None

    summary = {
        "schema_version": "e5.stage1.summary.v1",
        "created_utc": now_utc(),
        "stage": "Stage 1 only: Prompt 1 pure-semantic policy planning and schema validation",
        "scope": {
            "seed": config["scope"]["seed"],
            "split": "dev",
            "classes": config["scope"]["classes"],
            "whitelist": config["scope"]["whitelist_name"],
            "n_whitelist_features": config["scope"]["n_whitelist_features"],
            "manifest": relpath(manifest_path) if manifest_path else None,
            "manifest_sha256": manifest_file_sha,
            "manifest_used": manifest is not None,
            "raw_log": relpath(raw_path),
            "raw_log_sha256": sha256_file(raw_path),
            "n_planned": n_planned,
            "n_observed": len(observed),
            "n_missing": n_missing,
            "missing_sample_ids": missing,
            "n_unexpected_raw_records": n_unexpected,
            "unexpected_raw_sample_ids": unexpected,
            "test_set_generated": False,
            "test_set_evaluated": False,
        },
        "prompt": {
            "version": config["prompt1"]["version"],
            "template_path": config["prompt1"]["template_path"],
            "template_sha256": config["prompt1"]["template_sha256"],
            "current_template_sha256": sha256_text(prompt_template),
            "current_template_matches_frozen_config": bool(template_ok),
            "observed_template_hashes": template_hashes,
            "observed_rendered_prompt_sha256": raw_prompt_hashes,
            "messages": "one user message per sample; no hidden system prompt",
            "information_condition": "attack_type + original_features (81 numeric values + fixed protocol) + feature_dictionary (34 whitelist features) + feature_constraints; no baseline label, prediction, probability, gradient, model weight or feedback",
            "provenance_checks": "raw prompt_input and prompt text are rebuilt from the frozen source row/config and compared exactly before acceptance",
            "pipeline_integrity_failures_total": int(sum(pipeline_error_counts.values())),
        },
        "counts": {
            "planned": n_planned,
            "api_success": len(api_ok),
            "json_valid": len(json_valid),
            "schema_valid": len(schema_valid),
            "stage1_valid": len(accepted),
            "pipeline_integrity_valid": sum(1 for d in observed if d["pipeline_integrity_valid"]),
            "empty_policies_json_valid": int(n_empty_json_valid),
            "empty_policies_schema_valid": int(n_empty_schema_valid),
            "raw_records_present": len(observed),
        },
        "rates": {
            "api_success_rate_over_planned": rate(len(api_ok), n_planned),
            "json_valid_rate_over_planned": rate(len(json_valid), n_planned),
            "json_valid_rate_over_api_success": rate(len(json_valid), len(api_ok)),
            "schema_valid_rate_over_planned": rate(len(schema_valid), n_planned),
            "schema_valid_rate_over_api_success": rate(len(schema_valid), len(api_ok)),
            "schema_valid_rate_over_json_valid": rate(len(schema_valid), len(json_valid)),
            "stage1_valid_rate_over_planned": rate(len(accepted), n_planned),
            "empty_policy_rate_over_schema_valid": rate(n_empty_schema_valid, len(schema_valid)),
        },
        "all_planned_api_ok": bool(n_planned > 0 and len(api_ok) == n_planned),
        "all_json_valid": bool(n_planned > 0 and len(json_valid) == n_planned),
        "all_schema_valid": bool(n_planned > 0 and len(schema_valid) == n_planned),
        "all_stage1_valid": bool(n_planned > 0 and len(accepted) == n_planned),
        "schema_error_counts": dict(schema_error_counts),
        "schema_warning_counts": dict(schema_warning_counts),
        "pipeline_integrity_error_counts": dict(pipeline_error_counts),
        "modifications": {
            "aggregation_scope": "schema-valid Stage-1 policies only",
            "n_total": total_mods,
            "per_sample_mean_over_schema_valid": mean_or_none(n_mods_valid),
            "per_sample_min_over_schema_valid": min(n_mods_valid) if n_mods_valid else None,
            "per_sample_max_over_schema_valid": max(n_mods_valid) if n_mods_valid else None,
            "feature_stats": feature_stats,
            "top_features": feature_stats[:10],
            "feature_counts_by_attack_type": {
                at: by_class[at]["feature_counts"] for at in config["scope"]["classes"]
            },
            "top_features_by_attack_type": {
                at: by_class[at]["top_features"] for at in config["scope"]["classes"]
            },
            "confidence_counts": confidence_counts,
            "direction_counts": direction_counts,
            "ratio_stats": ratio_stats(ratios),
            "ratio_histogram": ratio_histogram(ratios),
            "zero_ratio_entries": int(sum(1 for r in valid_rows if r["ratio"] == 0.0)),
            "schema_valid_empty_policy_count": int(n_empty_schema_valid),
        },
        "by_attack_type": by_class,
        "api": {
            "provider": "DeepSeek",
            "base_url": config["llm"]["base_url"],
            "requested_model": config["llm"]["requested_model"],
            "returned_models": returned_models,
            "observed_requested_models": requested_models,
            "completion_requests_per_sample": 1,
            "note": "Stage 1 is single-shot: one completion request per planned sample. HTTP retry attempts are reported separately and are not policy-feedback iterations.",
            "n_completion_requests": n_planned,
            "n_api_success": len(api_ok),
            "http_attempts_total": int(sum(attempts)),
            "http_attempts_stats": basic_stats([float(a) for a in attempts]),
            "finish_reasons": dict(sorted(Counter(str(d["raw"].get("finish_reason")) for d in observed if isinstance(d.get("raw"), dict)).items())),
            "response_content_chars": basic_stats([float(x) for x in contents_chars]),
            "tokens": {
                "prompt_tokens_total": int(sum(prompt_tokens)),
                "completion_tokens_total": int(sum(completion_tokens)),
                "total_tokens_total": int(sum(total_tokens)),
                "prompt_tokens_stats": basic_stats([float(x) for x in prompt_tokens]),
                "completion_tokens_stats": basic_stats([float(x) for x in completion_tokens]),
                "total_tokens_stats": basic_stats([float(x) for x in total_tokens]),
                "aggregation_scope": "observed records with a usage object",
            },
            "elapsed_sec": {
                "total": float(sum(elapsed)),
                "mean": mean_or_none(elapsed),
                "median": median_or_none(elapsed),
                "min": float(min(elapsed)) if elapsed else None,
                "max": float(max(elapsed)) if elapsed else None,
                "aggregation_scope": "all observed completions including retry time",
            },
        },
        "stage_boundary": {
            "executed": ["Prompt 1 generation", "strict JSON parsing", "strict schema validation", "aggregate diagnostics"],
            "not_executed": ["Prompt 2", "Prompt 3", "feature execution", "delta application", "apply_constraints repair", "PPR", "ASR", "detector confidence after variant generation", "RF/XGB", "M3", "test evaluation"],
            "note": "This summary is descriptive of Stage-1 prompt outputs only. It is not an attack success result and contains no post-modification detector evaluation.",
        },
        "outputs": {
            "raw_responses": relpath(raw_path),
            "candidates": relpath(Path(args.out_candidates)),
            "schema_metrics": relpath(Path(args.out_schema)),
            "summary": relpath(Path(args.out_summary)),
        },
        "artifacts": {
            "config": "05_NIDS/configs/e5/stage1_config.json",
            "config_sha256": sha256_file(NIDS / "configs" / "e5" / "stage1_config.json"),
            "prompt_template": "05_NIDS/configs/e5/prompt1_semantic.md",
            "feature_budgets_csv": "05_NIDS/configs/e5/stage1_feature_budgets.csv",
            "dev60_manifest": "05_NIDS/outputs/E5/manifests/dev60_manifest.csv",
            "pilot12_manifest": "05_NIDS/outputs/E5/manifests/pilot12_manifest.csv",
        },
    }

    for p in out_paths:
        p.parent.mkdir(parents=True, exist_ok=True)
    Path(args.out_candidates).write_text(
        "".join(json.dumps(c, ensure_ascii=False) + "\n" for c in candidates), encoding="utf-8")
    Path(args.out_schema).write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in schema_rows), encoding="utf-8")
    Path(args.out_summary).write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    print("saved", args.out_candidates)
    print("saved", args.out_schema)
    print("saved", args.out_summary)
    print("planned", n_planned, "observed", len(observed), "missing", n_missing)
    print("api_ok", len(api_ok), "json_valid", len(json_valid), "schema_valid", len(schema_valid),
          "stage1_valid", len(accepted))
    print("all_stage1_valid", summary["all_stage1_valid"])
    print("mods_total", total_mods, "mean_per_valid_policy", summary["modifications"]["per_sample_mean_over_schema_valid"])
    print("top_features", summary["modifications"]["top_features"][:5])


def template_ok_template(prompt_template, config):
    # Kept as a separate small check for readability; exact hash is primary.
    for ph in config["prompt1"]["placeholders"]:
        if ph not in prompt_template:
            return False
    return True


if __name__ == "__main__":
    main()
