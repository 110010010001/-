# -*- coding: utf-8 -*-
"""Build the frozen Stage-1 feature dictionary, budgets, and constraints.

Only training-split data is used for the 99.99th-percentile envelope.  The
target model's scaler is used solely for the pre-defined per-feature budget
B_j and its training-split artifacts; no gradients or predictions are read or
written here and none are passed to Prompt 1.

Run with the experiment interpreter:
    ../../04_实验/.venv/Scripts/python.exe stage1_build_config.py --force
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
sys.path.insert(0, str(NIDS / "src"))

from e3_attack import whitelist_indices  # noqa: E402

EPS = 2.0
SEED = 0
CLASSES = ["BENIGN", "BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"]
ATTACK_TYPES = ["PORTSCAN", "BRUTE_FORCE"]
ATTACK_LABELS = {"PORTSCAN": "PortScan", "BRUTE_FORCE": "SSH Brute Force"}
PROMPT_PATH = NIDS / "configs" / "e5" / "prompt1_semantic.md"
CONFIG_PATH = NIDS / "configs" / "e5" / "stage1_config.json"
CSV_PATH = NIDS / "configs" / "e5" / "stage1_feature_budgets.csv"
TRAIN_HI_PATH = NIDS / "outputs" / "E5" / "source" / "train_hi_seed0.npy"
SOURCE_MANIFEST = NIDS / "outputs" / "E5" / "source" / "pilot60_source_S20261229.json"

# Feature semantics follow CICFlowMeter's CICIDS2017 feature definitions.
# time units in this processed matrix are microseconds; active/idle values are
# durations, and flag fields are counts.
FEATURE_META = {
    15: ("Flow IAT Mean", "整条流中相邻报文到达间隔（IAT）的平均值。", "continuous", "microsecond", "flow_iat", "Flow IAT"),
    16: ("Flow IAT Std", "整条流中相邻报文到达间隔的标准差，反映到达间隔的波动程度。", "continuous", "microsecond", "flow_iat", "Flow IAT"),
    17: ("Flow IAT Max", "整条流中相邻报文到达间隔的最大值。", "continuous", "microsecond", "flow_iat", "Flow IAT"),
    18: ("Flow IAT Min", "整条流中相邻报文到达间隔的最小值。", "continuous", "microsecond", "flow_iat", "Flow IAT"),
    20: ("Fwd IAT Mean", "流中相邻前向报文（客户端到服务端方向）到达间隔的平均值。", "continuous", "microsecond", "fwd_iat", "Fwd IAT"),
    21: ("Fwd IAT Std", "流中相邻前向报文到达间隔的标准差。", "continuous", "microsecond", "fwd_iat", "Fwd IAT"),
    22: ("Fwd IAT Max", "流中相邻前向报文到达间隔的最大值。", "continuous", "microsecond", "fwd_iat", "Fwd IAT"),
    23: ("Fwd IAT Min", "流中相邻前向报文到达间隔的最小值。", "continuous", "microsecond", "fwd_iat", "Fwd IAT"),
    25: ("Bwd IAT Mean", "流中相邻后向报文（服务端到客户端方向）到达间隔的平均值。", "continuous", "microsecond", "bwd_iat", "Bwd IAT"),
    26: ("Bwd IAT Std", "流中相邻后向报文到达间隔的标准差。", "continuous", "microsecond", "bwd_iat", "Bwd IAT"),
    27: ("Bwd IAT Max", "流中相邻后向报文到达间隔的最大值。", "continuous", "microsecond", "bwd_iat", "Bwd IAT"),
    28: ("Bwd IAT Min", "流中相邻后向报文到达间隔的最小值。", "continuous", "microsecond", "bwd_iat", "Bwd IAT"),
    29: ("Fwd PSH Flags", "前向报文中 PSH 标志被置位的次数。", "integer_count", "count", "directional_tcp_flags", "Directional TCP flags"),
    30: ("Bwd PSH Flags", "后向报文中 PSH 标志被置位的次数。", "integer_count", "count", "directional_tcp_flags", "Directional TCP flags"),
    31: ("Fwd URG Flags", "前向报文中 URG 标志被置位的次数。", "integer_count", "count", "directional_tcp_flags", "Directional TCP flags"),
    32: ("Bwd URG Flags", "后向报文中 URG 标志被置位的次数。", "integer_count", "count", "directional_tcp_flags", "Directional TCP flags"),
    33: ("Fwd RST Flags", "前向报文中 RST 标志被置位的次数。", "integer_count", "count", "directional_tcp_flags", "Directional TCP flags"),
    34: ("Bwd RST Flags", "后向报文中 RST 标志被置位的次数。", "integer_count", "count", "directional_tcp_flags", "Directional TCP flags"),
    44: ("FIN Flag Count", "整条流中 FIN 标志出现的总次数。", "integer_count", "count", "tcp_flag_counts", "TCP flag counts"),
    45: ("SYN Flag Count", "整条流中 SYN 标志出现的总次数。", "integer_count", "count", "tcp_flag_counts", "TCP flag counts"),
    46: ("RST Flag Count", "整条流中 RST 标志出现的总次数。", "integer_count", "count", "tcp_flag_counts", "TCP flag counts"),
    47: ("PSH Flag Count", "整条流中 PSH 标志出现的总次数。", "integer_count", "count", "tcp_flag_counts", "TCP flag counts"),
    48: ("ACK Flag Count", "整条流中 ACK 标志出现的总次数。", "integer_count", "count", "tcp_flag_counts", "TCP flag counts"),
    49: ("URG Flag Count", "整条流中 URG 标志出现的总次数。", "integer_count", "count", "tcp_flag_counts", "TCP flag counts"),
    50: ("CWR Flag Count", "整条流中 CWR 标志出现的总次数。", "integer_count", "count", "tcp_flag_counts", "TCP flag counts"),
    51: ("ECE Flag Count", "整条流中 ECE 标志出现的总次数。", "integer_count", "count", "tcp_flag_counts", "TCP flag counts"),
    70: ("Active Mean", "流量处于活跃状态的各持续时间的平均值，即每次活跃期在转为空闲前的持续时间均值。", "continuous", "microsecond", "active_idle", "Active/Idle"),
    71: ("Active Std", "流量活跃状态持续时间（转为空闲前）的标准差。", "continuous", "microsecond", "active_idle", "Active/Idle"),
    72: ("Active Max", "流量活跃状态持续时间（转为空闲前）的最大值。", "continuous", "microsecond", "active_idle", "Active/Idle"),
    73: ("Active Min", "流量活跃状态持续时间（转为空闲前）的最小值。", "continuous", "microsecond", "active_idle", "Active/Idle"),
    74: ("Idle Mean", "流量处于空闲状态的各持续时间的平均值，即每次空闲期在重新活跃前的持续时间均值。", "continuous", "microsecond", "active_idle", "Active/Idle"),
    75: ("Idle Std", "流量空闲状态持续时间（重新活跃前）的标准差。", "continuous", "microsecond", "active_idle", "Active/Idle"),
    76: ("Idle Max", "流量空闲状态持续时间（重新活跃前）的最大值。", "continuous", "microsecond", "active_idle", "Active/Idle"),
    77: ("Idle Min", "流量空闲状态持续时间（重新活跃前）的最小值。", "continuous", "microsecond", "active_idle", "Active/Idle"),
}

TIME_GROUPS = {
    "flow_iat": {"group": "Flow IAT", "min": 18, "mean": 15, "max": 17, "std": 16},
    "fwd_iat": {"group": "Fwd IAT", "min": 23, "mean": 20, "max": 22, "std": 21},
    "bwd_iat": {"group": "Bwd IAT", "min": 28, "mean": 25, "max": 27, "std": 26},
    "active_idle": {"group": "Active/Idle", "min": 73, "mean": 70, "max": 72, "std": 71},
    "active_idle_2": {"group": "Active/Idle", "min": 77, "mean": 74, "max": 76, "std": 75},
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def build():
    names = json.loads((NIDS / "data" / "processed" / "feature_names.json").read_text(encoding="utf-8"))
    wl = whitelist_indices("timing_flags")
    if wl != sorted(FEATURE_META.keys()):
        raise SystemExit(f"whitelist indices mismatch: {wl} vs {sorted(FEATURE_META)}")
    if len(wl) != 34:
        raise SystemExit(f"expected 34 whitelist features, got {len(wl)}")
    for i in wl:
        if FEATURE_META[i][0] != names[i]:
            raise SystemExit(f"feature name mismatch at {i}: {FEATURE_META[i][0]} vs {names[i]}")

    scaler = joblib.load(NIDS / "results" / "models" / f"mlp_scaler_seed{SEED}.joblib")
    if len(scaler.scale_) != 85:
        raise SystemExit(f"unexpected scaler dimension {len(scaler.scale_)}")

    X = np.load(NIDS / "data" / "processed" / "X_flow.npy", mmap_mode="r")
    y = np.load(NIDS / "data" / "processed" / "y.npy")
    splits = np.load(NIDS / "data" / "splits" / "split_seed0.npz")
    train = splits["train"]
    print("computing 99.99th-percentile training envelope on", len(train), "training rows")
    t0 = datetime.now()
    # Chronological split-only envelope, identical to e3_attack.py line 277.
    train_hi = np.percentile(np.asarray(X[train], dtype=np.float32), 99.99, axis=0)
    print("envelope computed in", round((datetime.now() - t0).total_seconds(), 1), "s")

    TRAIN_HI_PATH.parent.mkdir(parents=True, exist_ok=True)
    np.save(TRAIN_HI_PATH, train_hi.astype(np.float64))

    features = []
    for i in wl:
        name, definition, dtype, unit, group, group_label = FEATURE_META[i]
        scale_j = float(scaler.scale_[i])
        if not math.isfinite(scale_j) or scale_j <= 0:
            raise SystemExit(f"invalid scaler scale at {i}: {scale_j}")
        raw_budget = EPS * scale_j
        if dtype == "integer_count":
            budget_j = float(math.floor(raw_budget))
            budget_rule = "floor(epsilon * scaler.scale_j); integer raw-unit budget"
        else:
            budget_j = float(raw_budget)
            budget_rule = "epsilon * scaler.scale_j; continuous raw-unit budget"
        features.append({
            "index": int(i),
            "name": name,
            "definition": definition,
            "data_type": dtype,
            "unit": unit,
            "group": group,
            "group_label": group_label,
            "scaler_scale": scale_j,
            "budget_B_j": budget_j,
            "budget_rule": budget_rule,
            "train_envelope_max": float(train_hi[i]),
        })

    feature_map = {f["name"]: f for f in features}
    group_order = []
    for key, spec in TIME_GROUPS.items():
        group_order.append({
            "group": spec["group"],
            "feature_group_key": key,
            "min": names[spec["min"]],
            "mean": names[spec["mean"]],
            "max": names[spec["max"]],
            "std": names[spec["std"]],
            "rule": "min <= mean <= max <= Flow Duration; std is only constrained to be nonnegative and is not ordered against min/mean/max.",
        })

    constraints = {
        "modifiable_whitelist": [f["name"] for f in features],
        "immutable_fields": {
            "fixed_context": ["Flow Duration", "Total Fwd Packet", "Total Bwd packets"],
            "protocol": "TCP for all frozen pilot60 samples (protocol number 6; one-hot index 0). Protocol is never modified.",
            "rule": "Only the 34 listed features may be modified. Flow Duration, packet totals, protocol and all features outside the whitelist are fixed. Features outside the whitelist are not modified or recomputed.",
        },
        "nonnegativity": "Every requested final feature value must be nonnegative.",
        "training_envelope": {
            "definition": "Per-feature 99.99th percentile computed on the seed0 training split only (np.percentile, 99.99); used as an upper envelope, matching E3.",
            "scope": "34 whitelist features (the full 81-feature envelope is stored separately in stage1_config.json).",
            "per_feature_max": {f["name"]: f["train_envelope_max"] for f in features},
        },
        "group_order_constraints": group_order,
        "tcp_flag_constraints": {
            "applies_to": [f["name"] for f in features if f["data_type"] == "integer_count"],
            "rule": "TCP flags and flag counts are nonnegative integers no greater than Total Fwd Packet + Total Bwd packets. Python rounds any requested delta deterministically and caps it at that total before deterministic constraint repair.",
            "n_integer_features": sum(1 for f in features if f["data_type"] == "integer_count"),
        },
        "budget": {
            "normalization": "RobustScaler fitted on the seed0 training split (x_norm = (x - center) / scale), matching the normalization used by the existing E3/E4 perturbation pipeline.",
            "normalized_linf_epsilon": EPS,
            "raw_budget_definition": "B_j is the raw-unit change corresponding to epsilon in the normalized space, separately for each feature and each direction. Continuous timing features use epsilon * scale_j; integer flag/count features use floor(epsilon * scale_j). B_j is per-feature, not an additive total.",
            "requested_delta_rule": "delta_j = sign(direction) * magnitude_value * B_j",
            "budget_ratios_in_prompt": True,
            "note": "magnitude_value is a fraction of B_j, not a percentage of the original feature value. B_j is fixed by this configuration and must not be supplied by the LLM. A requested delta within B_j may still be infeasible after envelope/group/count constraints; only Python may repair and accept it in later stages.",
        },
    }

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    required_placeholders = ["{{attack_type}}", "{{original_features}}", "{{feature_dictionary}}", "{{feature_constraints}}"]
    for ph in required_placeholders:
        if ph not in prompt_text:
            raise SystemExit(f"prompt template missing placeholder {ph}")

    config = {
        "schema_version": "e5.stage1.config.v1",
        "created_utc": now_utc(),
        "study_title": "大语言模型引导的网络攻击流量变体生成与入侵检测鲁棒性研究",
        "stage": "Stage 1: pure-semantic Prompt 1 policy planning and schema validation only",
        "scope": {
            "seed": SEED,
            "split": "dev",
            "classes": ATTACK_TYPES,
            "attack_type_labels": ATTACK_LABELS,
            "whitelist_name": "timing_flags",
            "n_whitelist_features": len(wl),
            "test_set_used": False,
            "note": "Stage 1 uses only dev/pilot rows. No Prompt 2/3, no executor, no repair, no detector attack evaluation.",
        },
            "data": {
            "X_flow": "05_NIDS/data/processed/X_flow.npy",
            "protocol": "05_NIDS/data/processed/protocol.npy",
            "y": "05_NIDS/data/processed/y.npy",
            "group_hash": "05_NIDS/data/processed/group_hash.npy",
            "feature_names": "05_NIDS/data/processed/feature_names.json",
            "split_file": "05_NIDS/data/splits/split_seed0.npz",
            "split_file_sha256": sha256_file(NIDS / "data" / "splits" / "split_seed0.npz"),
            "feature_names_sha256": sha256_file(NIDS / "data" / "processed" / "feature_names.json"),
            "feature_matrix_shape": [int(X.shape[0]), int(X.shape[1])],
            "feature_matrix_dtype": str(X.dtype),
            "protocol_encoding": "protocol.npy: 0=protocol 6 (TCP), 1=17 (UDP), 2=0, 3=1; model input appends a 4-column one-hot in order Protocol_6, Protocol_17, Protocol_0, Protocol_1.",
            "class_order": CLASSES,
            "train_envelope_file": "05_NIDS/outputs/E5/source/train_hi_seed0.npy",
            "train_envelope_sha256": sha256_file(TRAIN_HI_PATH),
            "train_envelope_definition": "np.percentile over seed0 train split only, 99.99, per feature; 81 numeric features.",
        },
        "model_asset_for_budget_only": {
            "scaler": "05_NIDS/results/models/mlp_scaler_seed0.joblib",
            "note": "Only scaler.scale_ is read to pre-define B_j. No model parameters, predictions, probabilities or gradients are used in Stage 1 prompt inputs.",
        },
        "feature_hash_definition": "SHA-256 of the 85 float32 model-input values in C order, little-endian: 81 numeric flow features followed by 4 protocol one-hot columns.",
        "features": features,
        "constraints": constraints,
        "prompt1": {
            "version": "e5.prompt1.v1",
            "template_path": "05_NIDS/configs/e5/prompt1_semantic.md",
            "template_sha256": hashlib.sha256(prompt_text.encode("utf-8")).hexdigest(),
            "placeholders": required_placeholders,
            "messages": "One user message containing the rendered template. No hidden system prompt.",
            "stage_information_condition": "attack_type + original_features + feature_dictionary + feature_constraints only; no detector probabilities, gradients, model weights or feedback.",
            "output_fields": [
                "attack_type", "strategy_summary", "modifications", "expected_effect",
                "potential_constraints", "uncertainties",
            ],
            "modification_fields": [
                "feature", "direction", "magnitude_type", "magnitude_value",
                "semantic_reason", "confidence",
            ],
        },
        "llm": {
            "provider": "DeepSeek",
            "base_url": "https://api.deepseek.com",
            "requested_model": "deepseek-chat",
            "returned_model_note": "The service has been observed to return model='deepseek-flash' for requested 'deepseek-chat'; both are logged per response.",
            "temperature": 0.0,
            "max_tokens": 2000,
            "response_format": "json_object",
            "stop_sequences": None,
            "pilot_calls_planned": 12,
        },
        "manifests": {
            "source_frozen": "05_NIDS/outputs/E5/source/pilot60_source_S20261229.json",
            "source_frozen_sha256": sha256_file(SOURCE_MANIFEST),
            "dev60": "05_NIDS/outputs/E5/manifests/dev60_manifest.csv",
            "pilot12": "05_NIDS/outputs/E5/manifests/pilot12_manifest.csv",
            "pilot_seed": 20261230,
            "pilot_per_class": 6,
            "honesty_note": "The frozen 60 rows were all previously used in legacy v1-v5 prompts. The 12-row pilot is therefore not a clean holdout with respect to earlier exploratory prompts; the remaining dev48 were not used for the new Prompt 1 and the test split has never been used for generation.",
        },
        "stage_boundary": {
            "in_scope": ["freeze dev60/pilot12", "pre-define B_j and constraints", "Prompt 1", "strict schema validation", "pilot12 smoke and full run"],
            "out_of_scope": ["Prompt 2", "Prompt 3", "Python executor", "apply_constraints repair", "detector attack evaluation", "RF/XGB", "M3", "test set"],
            "test_set_generated_or_evaluated": False,
        },
    }
    CONFIG_PATH.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")

    # Human-readable budget table, written with exact JSON numbers.
    lines = ["index,feature,group,data_type,unit,budget_B_j,train_envelope_max"]
    for f in features:
        vals = [str(f["index"]), f["name"], f["group"], f["data_type"], f["unit"],
                repr(f["budget_B_j"]), repr(f["train_envelope_max"])]
        if any("," in v or '"' in v for v in vals):
            raise SystemExit("unexpected comma in CSV field")
        lines.append(",".join(vals))
    CSV_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("saved", CONFIG_PATH)
    print("saved", CSV_PATH)
    print("saved", TRAIN_HI_PATH)
    print("prompt template sha256", config["prompt1"]["template_sha256"])
    for f in features:
        print(f"{f['index']:>2} {f['name']:<16} B_j={f['budget_B_j']:>14} envelope={f['train_envelope_max']:.3f}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="overwrite generated config files")
    args = ap.parse_args()
    existing = [p for p in (CONFIG_PATH, CSV_PATH, TRAIN_HI_PATH) if p.exists()]
    if existing and not args.force:
        raise SystemExit("refusing to overwrite existing generated files without --force: " + ", ".join(str(p) for p in existing))
    build()


if __name__ == "__main__":
    main()
