# -*- coding: utf-8 -*-
"""Prompt-2 rendering, feedback views, anti-leak checks, and DeepSeek client."""
from __future__ import annotations

import copy
import hashlib
import json
import time
from pathlib import Path

import numpy as np
import requests

from stage1_generate import build_prompt_inputs, load_env, sha256_text
from stage1_schema import load_spec
from stage2_executor import CLASSES, sha256_file

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
E5 = NIDS / "outputs" / "E5"
PROMPT2 = NIDS / "configs" / "e5" / "prompt2_feedback.md"
STAGE2_CONFIG = NIDS / "configs" / "e5" / "stage2_config.json"
ENV_PATH = ROOT / "04_实验" / ".env"

FORBIDDEN_DETECTOR_KEYS = {
    "p_benign", "p_true_attack", "probabilities", "probabilities_change",
    "prediction", "prediction_id", "predicted_label", "predicted_class",
    "flipped_to_benign", "prediction_changed", "confidence_delta",
    "p_benign_delta", "p_true_attack_delta", "original_label", "logits",
    "gradient", "gradient_hint", "detector_feedback", "variant",
}


def load_stage2_config():
    return json.loads(STAGE2_CONFIG.read_text(encoding="utf-8"))


def prompt2_sha_check(config, template):
    if sha256_text(template) != config["prompt2"]["template_sha256"]:
        raise SystemExit("Prompt-2 template differs from frozen Stage-2 config")


def normalize_policy(policy, spec):
    """Return the executable strategy view passed as previous_strategy.

    It deliberately excludes prior feedback_analysis / decision / detector text.
    For a Stage-1 policy the key is ``modifications``; for Prompt-2 it is
    ``strategy_changes``. Item-level reason/source_of_feedback are retained so
    the next round can see what the previous revision claimed.
    """
    if not isinstance(policy, dict):
        raise ValueError("policy must be an object")
    mods = policy.get("modifications")
    if mods is None:
        mods = policy.get("strategy_changes")
    if not isinstance(mods, list):
        raise ValueError("policy has no modifications/strategy_changes list")
    out_mods = []
    for m in mods:
        if not isinstance(m, dict):
            continue
        row = {
            "feature": m.get("feature"),
            "direction": m.get("direction"),
            "magnitude_type": m.get("magnitude_type"),
            "magnitude_value": m.get("magnitude_value"),
            "semantic_reason": m.get("semantic_reason"),
            "confidence": m.get("confidence"),
        }
        if "reason" in m:
            row["reason"] = m["reason"]
        if "source_of_feedback" in m:
            row["source_of_feedback"] = m["source_of_feedback"]
        out_mods.append(row)
    out = {
        "attack_type": policy.get("attack_type"),
        "strategy_summary": policy.get("strategy_summary"),
        "modifications": out_mods,
        "expected_effect": policy.get("expected_effect"),
    }
    return out


def effective_policy_from_prompt2(policy):
    """Convert a validated Prompt-2 revise output to an executable policy."""
    mods = []
    for m in policy["strategy_changes"]:
        row = {
            "feature": m["feature"],
            "direction": m["direction"],
            "magnitude_type": m["magnitude_type"],
            "magnitude_value": m["magnitude_value"],
            "semantic_reason": m["semantic_reason"],
            "confidence": m["confidence"],
            "reason": m["reason"],
            "source_of_feedback": m["source_of_feedback"],
        }
        mods.append(row)
    return {
        "attack_type": policy["attack_type"],
        "strategy_summary": policy["strategy_summary"],
        "modifications": mods,
        "expected_effect": policy["expected_effect"],
    }


def constraint_feedback_view(execution):
    """Prompt-safe constraint/repair feedback (no detector fields)."""
    cf = copy.deepcopy(execution["constraint_feedback"])
    cf.pop("definitions", None)
    return cf


def remaining_budget_view(execution):
    rb = copy.deepcopy(execution["remaining_budget"])
    rb["per_feature"] = [
        {
            "feature": r["feature"],
            "unit": r["unit"],
            "budget_B_j": r["budget_B_j"],
            "current_delta_from_original_raw": r["current_delta_from_original_raw"],
            "used_budget_ratio": r["used_budget_ratio"],
            "remaining_increase_raw": r["remaining_increase_raw"],
            "remaining_decrease_raw": r["remaining_decrease_raw"],
            "remaining_increase_ratio_of_Bj": r["remaining_increase_ratio_of_Bj"],
            "remaining_decrease_ratio_of_Bj": r["remaining_decrease_ratio_of_Bj"],
        }
        for r in rb["per_feature"]
    ]
    return rb


def detector_feedback_view(execution):
    """Black-box detector summary; returns None when no accepted variant exists."""
    if not execution.get("accepted"):
        return None
    d = copy.deepcopy(execution["detector_feedback"])
    if not d.get("evaluated"):
        return None
    return d


def find_forbidden_detector_material(payload):
    """Return forbidden detector keys/tokens found outside the top-level placeholder.

    Used for B1.  The top-level detector_feedback key must be present and null.
    Individual LLM strategy items carry their own allowed 'confidence' field;
    detector confidence is not in the B1 payload.
    """
    hits = []
    if payload.get("detector_feedback") is not None:
        return ["top-level detector_feedback is not null"]
    without_placeholder = {k: v for k, v in payload.items() if k != "detector_feedback"}

    def walk(obj, path="$"):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in FORBIDDEN_DETECTOR_KEYS:
                    hits.append(f"{path}.{k}")
                walk(v, f"{path}.{k}")
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                walk(v, f"{path}[{i}]")

    walk(without_placeholder)
    # previous_strategy may contain model-authored free text (semantic_reason /
    # reason).  We do not treat the model's own wording as detector leakage; we
    # only scan Python-generated feedback/context for actual detector values.
    system_visible = {k: v for k, v in without_placeholder.items() if k != "previous_strategy"}
    blob = json.dumps(system_visible, ensure_ascii=False)
    for token in ("p_benign", "p_true_attack", "probabilities", "flipped_to_benign",
                  "predicted_label", "prediction_id", "prediction_changed", "confidence_delta"):
        if token in blob:
            hits.append("serialized:" + token)
    return hits


class Prompt2InputBuilder:
    def __init__(self):
        self.spec = load_spec()
        self.config = load_stage2_config()
        self.template = PROMPT2.read_text(encoding="utf-8")
        prompt2_sha_check(self.config, self.template)
        self.X = np.load(NIDS / "data" / "processed" / "X_flow.npy", mmap_mode="r")
        self.protocol = np.load(NIDS / "data" / "processed" / "protocol.npy")
        self.feature_names = json.loads(
            (NIDS / "data" / "processed" / "feature_names.json").read_text(encoding="utf-8"))

    def build(self, condition, round_index, sample, previous_policy, previous_execution):
        if condition not in ("B1", "B2"):
            raise ValueError("Prompt 2 is run only for B1/B2")
        original, dictionary, constraints = build_prompt_inputs(
            sample, self.X, self.protocol, self.feature_names, self.spec)
        det = None if condition == "B1" else detector_feedback_view(previous_execution)
        payload = {
            "attack_type": sample["attack_type"],
            "original_features": original,
            "feature_dictionary": dictionary,
            "feature_constraints": constraints,
            "previous_strategy": normalize_policy(previous_policy, self.spec),
            "previous_mutations": copy.deepcopy(previous_execution["previous_mutations"]),
            "constraint_feedback": constraint_feedback_view(previous_execution),
            "detector_feedback": det,
            "execution_status": copy.deepcopy(previous_execution["execution_status"]),
            "remaining_budget": remaining_budget_view(previous_execution),
            "round_index": int(round_index),
            "max_iterations": int(self.config["iteration"]["max_iterations"]),
        }
        if condition == "B1":
            holes = find_forbidden_detector_material(payload)
            if holes:
                raise RuntimeError(f"B1 detector-information leak detected: {holes}")
        prompt = render_prompt2(
            self.template,
            attack_type=payload["attack_type"],
            original_features=payload["original_features"],
            feature_dictionary=payload["feature_dictionary"],
            feature_constraints=payload["feature_constraints"],
            previous_strategy=payload["previous_strategy"],
            previous_mutations=payload["previous_mutations"],
            constraint_feedback=payload["constraint_feedback"],
            detector_feedback=payload["detector_feedback"],
            execution_status=payload["execution_status"],
            remaining_budget=payload["remaining_budget"],
            round_index=payload["round_index"],
            max_iterations=payload["max_iterations"],
        )
        for ph in self.config["prompt2"]["placeholders"]:
            if ph in prompt:
                raise RuntimeError(f"unreplaced Prompt-2 placeholder {ph}")
        return {
            "prompt_input": payload,
            "prompt": prompt,
            "messages": [{"role": "user", "content": prompt}],
            "template_sha256": sha256_text(self.template),
            "prompt_sha256": sha256_text(prompt),
            "prompt_version": self.config["prompt2"]["version"],
        }


def render_prompt2(template, attack_type, original_features, feature_dictionary, feature_constraints,
                   previous_strategy, previous_mutations, constraint_feedback, detector_feedback,
                   execution_status, remaining_budget, round_index, max_iterations):
    replacements = {
        "{{attack_type}}": attack_type,
        "{{original_features}}": json.dumps(original_features, ensure_ascii=False, indent=2),
        "{{feature_dictionary}}": json.dumps(feature_dictionary, ensure_ascii=False, indent=2),
        "{{feature_constraints}}": json.dumps(feature_constraints, ensure_ascii=False, indent=2),
        "{{previous_strategy}}": json.dumps(previous_strategy, ensure_ascii=False, indent=2),
        "{{previous_mutations}}": json.dumps(previous_mutations, ensure_ascii=False, indent=2),
        "{{constraint_feedback}}": json.dumps(constraint_feedback, ensure_ascii=False, indent=2),
        "{{detector_feedback}}": json.dumps(detector_feedback, ensure_ascii=False, indent=2),
        "{{execution_status}}": json.dumps(execution_status, ensure_ascii=False, indent=2),
        "{{remaining_budget}}": json.dumps(remaining_budget, ensure_ascii=False, indent=2),
        "{{round_index}}": str(round_index),
        "{{max_iterations}}": str(max_iterations),
    }
    out = template
    for key, value in replacements.items():
        out = out.replace(key, value)
    return out


class Prompt2Client:
    def __init__(self, max_attempts=4, sleep_base=2.0):
        self.env = load_env()
        self.config = load_stage2_config()
        llm = self.config["prompt2"]["llm"]
        key = self.env.get("DEEPSEEK_API_KEY")
        if not key:
            raise SystemExit("DEEPSEEK_API_KEY is not set in 04_实验/.env")
        base = (self.env.get("DEEPSEEK_BASE_URL") or "").rstrip("/")
        if base != llm["base_url"].rstrip("/"):
            raise SystemExit(f"env base URL differs from frozen Stage-2 config: {base!r}")
        if (self.env.get("DEEPSEEK_MODEL") or llm["requested_model"]) != llm["requested_model"]:
            raise SystemExit("env model differs from frozen Stage-2 config")
        self.key = key
        self.base = base
        self.llm = llm
        self.max_attempts = max_attempts
        self.sleep_base = sleep_base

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
                resp = requests.post(self.base + "/chat/completions", headers=headers, json=payload,
                                     timeout=(20, 180))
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
                    }
                last_error = f"HTTP {status}: {resp.text[:500]}"
                if status in (400, 401, 403, 404, 422):
                    break
            except Exception as exc:
                elapsed = round(time.perf_counter() - t_attempt, 3)
                history.append({"attempt": attempt, "http_status": status, "elapsed_sec": elapsed,
                                "exception": f"{type(exc).__name__}: {exc}"})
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
        }
