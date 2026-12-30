# -*- coding: utf-8 -*-
"""Stage-1 Prompt 1 generation against DeepSeek (sequential, single process).

Only the 12-row dev pilot is used.  Each record stores the full prompt input,
the raw response, token usage, timing, the requested model and the model name
reported by the service.  No gradient, probability, label or feedback signal is
ever placed in the Prompt 1 input.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import requests

from stage1_schema import load_spec

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
ENV_PATH = ROOT / "04_实验" / ".env"
PROMPT_PATH = NIDS / "configs" / "e5" / "prompt1_semantic.md"
MANIFEST_PATH = NIDS / "outputs" / "E5" / "manifests" / "pilot12.json"
OUT_DEFAULT = NIDS / "outputs" / "E5" / "raw_responses" / "stage1_prompt1_pilot12.jsonl"

PROTOCOL_INFO = {
    0: ("Protocol_6", 6, "TCP"),
    1: ("Protocol_17", 17, "UDP"),
    2: ("Protocol_0", 0, "HOPOPT"),
    3: ("Protocol_1", 1, "ICMP"),
}


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_env(path=ENV_PATH):
    env = {}
    for line in Path(path).read_text(encoding="utf-8-sig").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def render_prompt(template, attack_type, original_features, feature_dictionary, feature_constraints):
    out = template
    replacements = {
        "{{attack_type}}": attack_type,
        "{{original_features}}": json.dumps(original_features, ensure_ascii=False, indent=2),
        "{{feature_dictionary}}": json.dumps(feature_dictionary, ensure_ascii=False, indent=2),
        "{{feature_constraints}}": json.dumps(feature_constraints, ensure_ascii=False, indent=2),
    }
    for key, value in replacements.items():
        out = out.replace(key, value)
    return out


def build_prompt_inputs(sample, X, protocol, feature_names, spec):
    row = int(sample["source_row"])
    x = np.asarray(X[row], dtype=np.float32)
    proto_code = int(protocol[row])
    if proto_code not in PROTOCOL_INFO:
        raise SystemExit(f"unexpected protocol code at row {row}: {proto_code}")
    proto_feature, proto_number, proto_name = PROTOCOL_INFO[proto_code]
    original_features = {
        "protocol": {
            "name": proto_name,
            "protocol_number": proto_number,
            "model_input": proto_feature,
            "note": "Protocol is fixed context and is not modifiable.",
        },
        "values": {feature_names[i]: float(x[i]) for i in range(len(feature_names))},
    }
    dictionary = []
    for f in spec["config"]["features"]:
        dictionary.append({
            "feature": f["name"],
            "index": f["index"],
            "definition": f["definition"],
            "data_type": f["data_type"],
            "unit": f["unit"],
            "group_label": f["group_label"],
            "budget_B_j": f["budget_B_j"],
            "budget_unit": f["unit"],
        })
    constraints = spec["config"]["constraints"]
    return original_features, dictionary, constraints


def call_api(env, config, messages, max_attempts=4):
    key = env.get("DEEPSEEK_API_KEY")
    if not key:
        raise SystemExit("DEEPSEEK_API_KEY is not set in 04_实验/.env")
    base = (env.get("DEEPSEEK_BASE_URL") or "").rstrip("/")
    if base != config["llm"]["base_url"].rstrip("/"):
        raise SystemExit(f"base URL differs from frozen config: env={base!r}")
    env_model = env.get("DEEPSEEK_MODEL") or config["llm"]["requested_model"]
    if env_model != config["llm"]["requested_model"]:
        raise SystemExit(f"env model {env_model!r} differs from frozen config {config['llm']['requested_model']!r}")
    payload = {
        "model": config["llm"]["requested_model"],
        "messages": messages,
        "temperature": config["llm"]["temperature"],
        "max_tokens": config["llm"]["max_tokens"],
        "response_format": {"type": config["llm"]["response_format"]},
        "stream": False,
    }
    headers = {"Authorization": "Bearer " + key, "Content-Type": "application/json"}
    history = []
    t0 = time.perf_counter()
    last_error = None
    for attempt in range(1, max_attempts + 1):
        t_attempt = time.perf_counter()
        status = None
        try:
            resp = requests.post(base + "/chat/completions", headers=headers, json=payload,
                                 timeout=(20, 180))
            status = resp.status_code
            elapsed = round(time.perf_counter() - t_attempt, 3)
            history.append({"attempt": attempt, "http_status": status, "elapsed_sec": elapsed})
            if status == 200:
                data = resp.json()
                choice = (data.get("choices") or [{}])[0]
                content = (choice.get("message") or {}).get("content")
                result = {
                    "ok": bool(isinstance(content, str) and content.strip()),
                    "http_status": status,
                    "error": None if (isinstance(content, str) and content.strip()) else "empty response content",
                    "response_id": data.get("id"),
                    "requested_model": payload["model"],
                    "returned_model": data.get("model"),
                    "content": content if isinstance(content, str) else None,
                    "finish_reason": choice.get("finish_reason"),
                    "usage": data.get("usage"),
                    "elapsed_sec": round(time.perf_counter() - t0, 3),
                    "attempts": attempt,
                    "attempt_history": history,
                }
                return result
            if status in (401, 403, 400, 404, 422):
                last_error = f"HTTP {status}: {resp.text[:500]}"
                break
            last_error = f"HTTP {status}: {resp.text[:500]}"
        except Exception as exc:  # network, timeout, malformed JSON envelope
            elapsed = round(time.perf_counter() - t_attempt, 3)
            history.append({"attempt": attempt, "http_status": status, "elapsed_sec": elapsed,
                            "exception": f"{type(exc).__name__}: {exc}"})
            last_error = f"{type(exc).__name__}: {exc}"
        if attempt < max_attempts:
            time.sleep(min(2 ** (attempt - 1), 10))
    return {
        "ok": False,
        "http_status": history[-1].get("http_status") if history else None,
        "error": last_error,
        "response_id": None,
        "requested_model": payload["model"],
        "returned_model": None,
        "content": None,
        "finish_reason": None,
        "usage": None,
        "elapsed_sec": round(time.perf_counter() - t0, 3),
        "attempts": len(history),
        "attempt_history": history,
    }


def read_existing(path: Path):
    records = []
    if not path.exists():
        return records
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if line.strip():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SystemExit(f"existing raw log line {line_no} is not valid JSON: {exc}")
            records.append(rec)
    ids = [r.get("sample_id") for r in records]
    if len(ids) != len(set(ids)):
        raise SystemExit("existing raw log has duplicate sample_id values")
    return records


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=str(MANIFEST_PATH))
    ap.add_argument("--out", default=str(OUT_DEFAULT))
    ap.add_argument("--limit", type=int, default=0, help="debug/smoke only; official pilot run uses all 12")
    ap.add_argument("--resume", action="store_true", help="append only samples not already present")
    ap.add_argument("--sleep", type=float, default=0.5, help="seconds between sequential requests")
    ap.add_argument("--max-attempts", type=int, default=4)
    args = ap.parse_args()

    out_path = Path(args.out)
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    spec = load_spec()
    config = spec["config"]
    if manifest.get("split") != "dev":
        raise SystemExit("Stage 1 only permits the dev split")
    if any(s.get("split") != "dev" for s in manifest["samples"]):
        raise SystemExit("manifest contains non-dev samples")

    template = PROMPT_PATH.read_text(encoding="utf-8")
    template_sha = sha256_text(template)
    if template_sha != config["prompt1"]["template_sha256"]:
        raise SystemExit("prompt template differs from frozen config hash")
    if config["llm"]["temperature"] != 0.0:
        raise SystemExit("frozen Stage-1 config must use temperature 0.0")
    for ph in config["prompt1"]["placeholders"]:
        if ph not in template:
            raise SystemExit(f"template missing placeholder {ph}")

    X = np.load(NIDS / "data" / "processed" / "X_flow.npy", mmap_mode="r")
    protocol = np.load(NIDS / "data" / "processed" / "protocol.npy")
    feature_names = json.loads((NIDS / "data" / "processed" / "feature_names.json").read_text(encoding="utf-8"))
    env = load_env()

    samples = manifest["samples"]
    if args.limit and args.limit > 0:
        samples = samples[: args.limit]
    planned_ids = [s["sample_id"] for s in samples]

    existing = read_existing(out_path)
    if existing and not args.resume:
        raise SystemExit(f"raw log already exists ({out_path}); use --resume or choose a new --out")
    done_ids = {r["sample_id"] for r in existing}
    to_run = [s for s in samples if s["sample_id"] not in done_ids]

    out_path.parent.mkdir(parents=True, exist_ok=True)
    print("manifest", args.manifest, "n", len(samples))
    print("out", out_path, "already_present", len(done_ids), "to_run", len(to_run))
    print("prompt_version", config["prompt1"]["version"], "template_sha256", template_sha)

    n_ok = 0
    with open(out_path, "a", encoding="utf-8", newline="\n") as f:
        for idx, sample in enumerate(to_run, start=1):
            original, dictionary, constraints = build_prompt_inputs(
                sample, X, protocol, feature_names, spec,
            )
            if set(original.keys()) != {"protocol", "values"}:
                raise SystemExit("internal error: unexpected original_features keys")
            prompt = render_prompt(template, sample["attack_type"], original, dictionary, constraints)
            if any(ph in prompt for ph in config["prompt1"]["placeholders"]):
                raise SystemExit("internal error: unreplaced prompt placeholder")
            messages = [{"role": "user", "content": prompt}]
            prompt_input = {
                "attack_type": sample["attack_type"],
                "original_features": original,
                "feature_dictionary": dictionary,
                "feature_constraints": constraints,
            }
            print(f"[{idx}/{len(to_run)}] {sample['sample_id']} row={sample['source_row']} {sample['attack_type']} ...",
                  end=" ", flush=True)
            started_utc = now_utc()
            result = call_api(env, config, messages, max_attempts=args.max_attempts)
            rec = {
                "schema_version": "e5.stage1.raw_response.v1",
                "run_id": "e5.stage1.prompt1." + Path(args.manifest).stem,
                "stage": "stage1_prompt1",
                "prompt_version": config["prompt1"]["version"],
                "template_path": config["prompt1"]["template_path"],
                "template_sha256": template_sha,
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
                "finished_utc": now_utc(),
            }
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            if result["ok"]:
                n_ok += 1
            print(f"ok={result['ok']} status={result['http_status']} model={result['returned_model']} "
                  f"elapsed={result['elapsed_sec']}s finish={result['finish_reason']} chars={rec['content_chars']}",
                  flush=True)
            if idx < len(to_run):
                time.sleep(max(0.0, args.sleep))

    final = read_existing(out_path)
    print("done: existing", len(existing), "+ new", len(to_run), "=>", len(final), "records;",
          "new_ok", n_ok, "/", len(to_run))
    print("raw log", out_path)


if __name__ == "__main__":
    main()
