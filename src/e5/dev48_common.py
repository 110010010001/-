# -*- coding: utf-8 -*-
"""Shared helpers for the dev48 extension (Stage 1-3).

The dev48 batch keeps the frozen Stage-1/2 contract unchanged.  This module
adds only batch-run mechanics: a 30-second per-call HTTP timeout, no automatic
retry, thread-safe incremental JSONL writing, and a hash verifier for the
frozen extension configuration.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

from stage1_generate import load_env
from stage2_executor import sha256_file

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
E5 = NIDS / "outputs" / "E5"
DEV48 = E5 / "dev48"
CONFIGS = NIDS / "configs" / "e5"
MANIFESTS = E5 / "manifests"
DEV48_MANIFEST = MANIFESTS / "dev48.json"
DEV48_MANIFEST_CSV = MANIFESTS / "dev48.csv"
STAGE1_CONFIG = CONFIGS / "stage1_config.json"
STAGE2_CONFIG = CONFIGS / "stage2_config.json"
STAGE1_PROMPT = CONFIGS / "prompt1_semantic.md"
STAGE2_PROMPT = CONFIGS / "prompt2_feedback.md"

DEV48_STAGE1_CONFIG = CONFIGS / "dev48_stage1_config.json"
DEV48_STAGE2_CONFIG = CONFIGS / "dev48_stage2_config.json"
DEV48_STAGE3_CONFIG = CONFIGS / "dev48_stage3_config.json"


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def rel(path: Path) -> str:
    return Path(path).resolve().relative_to(ROOT).as_posix()


def abs_path(relative: str) -> Path:
    return ROOT / relative


def read_jsonl(path: Path):
    records = []
    path = Path(path)
    if not path.exists():
        return records
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if line.strip():
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise SystemExit(f"invalid JSONL at {path}:{line_no}: {exc}") from exc
    return records


def verify_frozen_hashes(cfg, groups=("frozen_inputs", "frozen_implementation")):
    for group in groups:
        for name, ent in cfg.get(group, {}).items():
            p = abs_path(ent["path"])
            if not p.exists():
                raise SystemExit(f"missing frozen file {name}: {p}")
            actual = sha256_file(p)
            if actual != ent["sha256"]:
                raise SystemExit(
                    f"frozen hash mismatch for {name} ({p}): config={ent['sha256']} actual={actual}"
                )


class ThreadSafeJSONL:
    """Append-only JSONL writer; each append is flushed before returning."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.lines = 0
        if self.path.exists():
            with open(self.path, "r", encoding="utf-8") as f:
                self.lines = sum(1 for line in f if line.strip())
        self.fh = open(self.path, "a", encoding="utf-8", newline="\n")

    def append(self, obj):
        data = json.dumps(obj, ensure_ascii=False) + "\n"
        with self.lock:
            self.fh.write(data)
            self.fh.flush()
            self.lines += 1
            return self.lines

    def close(self):
        with self.lock:
            self.fh.flush()
            self.fh.close()


class Dev48Client:
    """DeepSeek chat client with timeout=30s and no silent retry by default."""

    def __init__(self, llm_config, timeout_sec=30.0, max_attempts=1, sleep_base=2.0):
        self.env = load_env()
        self.llm = llm_config
        self.timeout_sec = float(timeout_sec)
        self.max_attempts = int(max_attempts)
        self.sleep_base = float(sleep_base)
        key = self.env.get("DEEPSEEK_API_KEY")
        if not key:
            raise SystemExit("DEEPSEEK_API_KEY is not set in 04_实验/.env")
        base = (self.env.get("DEEPSEEK_BASE_URL") or "").rstrip("/")
        if base != self.llm["base_url"].rstrip("/"):
            raise SystemExit(f"env base URL differs from frozen config: {base!r}")
        if (self.env.get("DEEPSEEK_MODEL") or self.llm["requested_model"]) != self.llm["requested_model"]:
            raise SystemExit("env model differs from frozen config")
        self.key = key
        self.base = base

    def chat(self, messages):
        payload = {
            "model": self.llm["requested_model"],
            "messages": messages,
            "temperature": self.llm["temperature"],
            "max_tokens": self.llm["max_tokens"],
            "response_format": {"type": self.llm["response_format"]},
            "stream": False,
        }
        headers = {"Authorization": "Bearer " + self.key, "Content-Type": "application/json"}
        history = []
        t0 = time.perf_counter()
        last_error = None
        for attempt in range(1, self.max_attempts + 1):
            t_attempt = time.perf_counter()
            status = None
            try:
                resp = requests.post(
                    self.base + "/chat/completions",
                    headers=headers,
                    json=payload,
                    timeout=self.timeout_sec,
                )
                status = resp.status_code
                elapsed = round(time.perf_counter() - t_attempt, 3)
                history.append({"attempt": attempt, "http_status": status, "elapsed_sec": elapsed})
                if status == 200:
                    data = resp.json()
                    choice = (data.get("choices") or [{}])[0]
                    content = (choice.get("message") or {}).get("content")
                    return {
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
                        "timeout_sec": self.timeout_sec,
                    }
                last_error = f"HTTP {status}: {resp.text[:500]}"
                if status in (400, 401, 403, 404, 422):
                    break
            except Exception as exc:  # network, timeout, malformed JSON envelope
                elapsed = round(time.perf_counter() - t_attempt, 3)
                history.append({
                    "attempt": attempt,
                    "http_status": status,
                    "elapsed_sec": elapsed,
                    "exception": f"{type(exc).__name__}: {exc}",
                })
                last_error = f"{type(exc).__name__}: {exc}"
            if attempt < self.max_attempts:
                time.sleep(min(self.sleep_base ** (attempt - 1), 10))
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
            "timeout_sec": self.timeout_sec,
        }
