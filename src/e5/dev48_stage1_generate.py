# -*- coding: utf-8 -*-
"""Concurrent Stage-1 Prompt-1 generation for the 48 dev48 samples.

Uses the frozen Prompt 1 and model configuration.  Calls are concurrent across
samples (max_workers=5), each HTTP request has timeout=30s and no automatic
retry, and every raw record is appended/flushed immediately.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import threading
import time
from collections import Counter
from pathlib import Path

import numpy as np

from dev48_common import (
    ROOT, NIDS, E5, DEV48, DEV48_STAGE1_CONFIG, DEV48_MANIFEST,
    ThreadSafeJSONL, Dev48Client, now_utc, read_jsonl, sha256_text,
    verify_frozen_hashes, abs_path,
)
from stage1_generate import build_prompt_inputs, load_env, render_prompt
from stage1_schema import load_spec
from stage2_executor import sha256_file


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=str(DEV48_STAGE1_CONFIG))
    ap.add_argument("--resume", action="store_true")
    args = ap.parse_args()

    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    verify_frozen_hashes(cfg)
    spec = load_spec()
    config = spec["config"]
    prompt_template = Path(abs_path(cfg["inherits_frozen_stage1"]["stage1_prompt"]["path"])).read_text(encoding="utf-8")
    if sha256_text(prompt_template) != config["prompt1"]["template_sha256"]:
        raise SystemExit("prompt template differs from frozen Stage-1 config")
    if config["llm"]["temperature"] != 0.0:
        raise SystemExit("frozen Stage-1 config must use temperature 0.0")

    manifest_path = abs_path(cfg["scope"]["manifest"])
    if sha256_file(manifest_path) != cfg["scope"]["manifest_sha256"]:
        raise SystemExit("dev48 manifest hash differs from frozen dev48 config")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("name") != "dev48" or len(manifest["samples"]) != 48:
        raise SystemExit("dev48 manifest scope mismatch")

    raw_path = abs_path(cfg["outputs"]["raw_responses"])
    existing = read_jsonl(raw_path)
    if existing and not args.resume:
        raise SystemExit(f"raw log already exists ({raw_path}); use --resume or choose a new output")
    existing_ids = []
    for r in existing:
        if not r.get("ok"):
            raise SystemExit(f"existing raw log contains a failed record for {r.get('sample_id')}; inspect before retry")
        existing_ids.append(r.get("sample_id"))
    if len(existing_ids) != len(set(existing_ids)):
        raise SystemExit("existing raw log has duplicate sample_id values")
    done_ids = set(existing_ids)

    samples = manifest["samples"]
    plan_ids = {s["sample_id"] for s in samples}
    if done_ids - plan_ids:
        raise SystemExit("existing raw log contains samples outside dev48 manifest")
    to_run = [s for s in samples if s["sample_id"] not in done_ids]
    if not to_run:
        print("nothing to do: all 48 samples already present")
        return

    run_cfg = cfg["run"]
    max_workers = int(run_cfg["max_workers"])
    timeout_sec = float(run_cfg["api_timeout_sec"])
    max_attempts = int(run_cfg["max_attempts"])
    if max_workers != 5 or timeout_sec != 30.0 or max_attempts != 1:
        raise SystemExit(f"unexpected frozen run settings: workers={max_workers} timeout={timeout_sec} attempts={max_attempts}")

    X = np.load(NIDS / "data" / "processed" / "X_flow.npy", mmap_mode="r")
    protocol = np.load(NIDS / "data" / "processed" / "protocol.npy")
    feature_names = json.loads((NIDS / "data" / "processed" / "feature_names.json").read_text(encoding="utf-8"))
    client = Dev48Client(config["llm"], timeout_sec=timeout_sec, max_attempts=max_attempts)
    writer = ThreadSafeJSONL(raw_path)
    abort = threading.Event()
    failures = []
    lock = threading.Lock()
    progress = {"done": 0, "ok": 0, "failed": 0}

    def work(sample):
        if abort.is_set():
            return {"sample_id": sample["sample_id"], "skipped": True, "ok": False}
        try:
            original, dictionary, constraints = build_prompt_inputs(sample, X, protocol, feature_names, spec)
            if set(original.keys()) != {"protocol", "values"}:
                raise RuntimeError("unexpected original_features keys")
            prompt = render_prompt(prompt_template, sample["attack_type"], original, dictionary, constraints)
            if any(ph in prompt for ph in config["prompt1"]["placeholders"]):
                raise RuntimeError("unreplaced Prompt-1 placeholder")
            messages = [{"role": "user", "content": prompt}]
            prompt_input = {
                "attack_type": sample["attack_type"],
                "original_features": original,
                "feature_dictionary": dictionary,
                "feature_constraints": constraints,
            }
            started_utc = now_utc()
            result = client.chat(messages)
            rec = {
                "schema_version": "e5.stage1.raw_response.v1",
                "run_id": "e5.stage1.prompt1.dev48",
                "stage": "stage1_prompt1",
                "batch": "dev48",
                "prompt_version": config["prompt1"]["version"],
                "template_path": config["prompt1"]["template_path"],
                "template_sha256": config["prompt1"]["template_sha256"],
                "prompt_sha256": sha256_text(prompt),
                "sample_id": sample["sample_id"],
                "source_row": sample["source_row"],
                "attack_type": sample["attack_type"],
                "started_utc": started_utc,
                "requested_model": result["requested_model"],
                "returned_model": result["returned_model"],
                "base_url": config["llm"]["base_url"],
                "temperature": config["llm"]["temperature"],
                "max_tokens": config["llm"]["max_tokens"],
                "response_format": config["llm"]["response_format"],
                "messages": messages,
                "prompt_input": prompt_input,
                "ok": result["ok"],
                "http_status": result["http_status"],
                "error": result["error"],
                "response_id": result["response_id"],
                "finish_reason": result["finish_reason"],
                "usage": result["usage"],
                "content": result["content"],
                "content_chars": len(result["content"]) if result["content"] else 0,
                "elapsed_sec": result["elapsed_sec"],
                "attempts": result["attempts"],
                "attempt_history": result["attempt_history"],
                "timeout_sec": result.get("timeout_sec"),
                "max_workers": max_workers,
                "finished_utc": now_utc(),
            }
            writer.append(rec)
            ok = bool(result["ok"])
            with lock:
                progress["done"] += 1
                progress["ok"] += 1 if ok else 0
                progress["failed"] += 0 if ok else 1
            print(f"[dev48 Stage1] {sample['sample_id']} ok={ok} status={result['http_status']} "
                  f"model={result['returned_model']} elapsed={result['elapsed_sec']}s", flush=True)
            if not ok:
                abort.set()
                with lock:
                    failures.append({
                        "sample_id": sample["sample_id"], "round": None,
                        "stage": "stage1", "error": result.get("error"),
                        "http_status": result.get("http_status"),
                        "response_id": result.get("response_id"),
                        "timeout_sec": result.get("timeout_sec"),
                    })
            else:
                time.sleep(max(0.0, float(run_cfg.get("sleep_between_requests_per_worker_sec", 0.0))))
            return {"sample_id": sample["sample_id"], "ok": ok, "skipped": False}
        except Exception as exc:
            abort.set()
            with lock:
                progress["done"] += 1
                progress["failed"] += 1
                failures.append({
                    "sample_id": sample["sample_id"], "round": None,
                    "stage": "stage1", "error": f"{type(exc).__name__}: {exc}",
                })
            print(f"[dev48 Stage1] {sample['sample_id']} EXCEPTION {type(exc).__name__}: {exc}", flush=True)
            return {"sample_id": sample["sample_id"], "ok": False, "skipped": False}

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [pool.submit(work, s) for s in to_run]
            results = [f.result() for f in concurrent.futures.as_completed(futures)]
    finally:
        writer.close()

    skipped = sum(1 for r in results if r.get("skipped"))
    print(f"[dev48 Stage1] done: existing={len(done_ids)} new={len(to_run)} executed={len(to_run)-skipped} "
          f"ok={progress['ok']} failed={progress['failed']} skipped_after_abort={skipped}", flush=True)
    if failures:
        fail_path = DEV48 / "analysis" / "stage1_failures.json"
        fail_path.parent.mkdir(parents=True, exist_ok=True)
        fail_path.write_text(json.dumps(failures, ensure_ascii=False, indent=2), encoding="utf-8")
        raise SystemExit(f"Stage-1 dev48 batch halted after failure(s); see {fail_path}")


if __name__ == "__main__":
    main()
