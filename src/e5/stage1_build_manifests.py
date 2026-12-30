# -*- coding: utf-8 -*-
"""Freeze dev60 and pilot12 manifests with baseline metadata.

The frozen source is the unique-group, MLP-correct dev pilot manifest from
the legacy exploration.  This script verifies that provenance against the
data, computes the clean MLP baseline and an 85-dimensional feature hash, and
marks a deterministic stratified pilot12 subset.  It never predicts on test.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import torch

ROOT = Path(r"F:\project\安全通论\end")
NIDS = ROOT / "05_NIDS"
sys.path.insert(0, str(NIDS / "src"))

from e3_attack import load_mlp  # noqa: E402

SEED = 0
SOURCE = NIDS / "outputs" / "E5" / "source" / "pilot60_source_S20261229.json"
CONFIG = NIDS / "configs" / "e5" / "stage1_config.json"
OUTDIR = NIDS / "outputs" / "E5" / "manifests"
CLASSES = ["BENIGN", "BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"]
ATTACK_TYPES = ["PORTSCAN", "BRUTE_FORCE"]
ATTACK_LABEL_ID = {"PORTSCAN": 4, "BRUTE_FORCE": 1}
PROTOCOL_NAMES = {0: ("Protocol_6", 6, "TCP"), 1: ("Protocol_17", 17, "UDP"), 2: ("Protocol_0", 0, "HOPOPT"), 3: ("Protocol_1", 1, "ICMP")}
PILOT_SEED = 20261230
PILOT_PER_CLASS = 6

CSV_COLUMNS = [
    "sample_id", "manifest_order", "source_row", "source_group_id", "attack_type",
    "original_label", "original_label_id", "baseline_prediction", "baseline_prediction_id",
    "baseline_correct", "baseline_p_benign", "baseline_p_true", "protocol",
    "feature_hash", "split", "subset", "source_manifest_index",
]


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def feature_hash(full85: np.ndarray) -> str:
    arr = np.ascontiguousarray(full85, dtype="<f4")
    if arr.shape != (85,):
        raise ValueError(f"expected 85 features, got {arr.shape}")
    return hashlib.sha256(arr.tobytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    targets = [OUTDIR / name for name in (
        "dev60_manifest.csv", "dev60_manifest.json", "pilot12_manifest.csv", "pilot12_manifest.json",
    )]
    existing = [str(p) for p in targets if p.exists()]
    if existing and not args.force:
        raise SystemExit("refusing to overwrite existing manifests without --force: " + ", ".join(existing))
    OUTDIR.mkdir(parents=True, exist_ok=True)

    config = json.loads(CONFIG.read_text(encoding="utf-8"))
    if config["manifests"]["source_frozen_sha256"] != sha256_file(SOURCE):
        raise SystemExit("frozen source manifest hash does not match config")

    source = json.loads(SOURCE.read_text(encoding="utf-8"))
    samples = source["samples"]
    if source.get("n") != 60 or len(samples) != 60:
        raise SystemExit(f"unexpected source size: n={source.get('n')} len={len(samples)}")
    counts = {t: sum(1 for s in samples if s["attack_type"] == t) for t in ATTACK_TYPES}
    if counts != {"PORTSCAN": 30, "BRUTE_FORCE": 30}:
        raise SystemExit(f"unexpected class counts: {counts}")
    if source.get("split") != "dev":
        raise SystemExit(f"source is not dev: {source.get('split')}")
    rows = [int(s["row"]) for s in samples]
    if len(set(rows)) != 60:
        raise SystemExit("duplicate source rows")
    source_groups = [str(s["group_hash"]) for s in samples]
    if len(set(source_groups)) != 60:
        raise SystemExit("source group hashes are not unique")

    X = np.load(NIDS / "data" / "processed" / "X_flow.npy", mmap_mode="r")
    p = np.load(NIDS / "data" / "processed" / "protocol.npy")
    y = np.load(NIDS / "data" / "processed" / "y.npy")
    gh = np.load(NIDS / "data" / "processed" / "group_hash.npy")
    splits = np.load(NIDS / "data" / "splits" / "split_seed0.npz")
    dev = set(int(v) for v in splits["dev"])
    test = set(int(v) for v in splits["test"])
    for s in samples:
        row = int(s["row"])
        at = s["attack_type"]
        if row in test:
            raise SystemExit(f"source row {row} is in test")
        if row not in dev:
            raise SystemExit(f"source row {row} is not in dev")
        if at not in ATTACK_TYPES:
            raise SystemExit(f"unexpected attack_type {at}")
        if int(s["label"]) != ATTACK_LABEL_ID[at]:
            raise SystemExit(f"label/attack mismatch at row {row}")
        if int(y[row]) != int(s["label"]):
            raise SystemExit(f"frozen label differs from y at row {row}")
        if str(int(gh[row])) != str(s["group_hash"]):
            raise SystemExit(f"group hash differs from data at row {row}")
        if str(int(p[row])) not in {"0", "1", "2", "3"}:
            raise SystemExit(f"unexpected protocol code at row {row}: {p[row]}")

    # Build the exact 85-dimensional model input for the 60 frozen rows.
    Xrows = np.asarray(X[rows], dtype=np.float32)
    if Xrows.shape != (60, 81):
        raise SystemExit(f"unexpected X slice shape: {Xrows.shape}")
    if not np.isfinite(Xrows).all():
        raise SystemExit("non-finite feature values in frozen source")
    proto = np.asarray(p[rows], dtype=np.int64)
    full85 = np.hstack([Xrows, np.eye(4, dtype=np.float32)[proto]]).astype(np.float32)

    model, scaler, ck = load_mlp(SEED)
    model.eval()
    device = "cuda" if torch.cuda.is_available() else "cpu"
    model.to(device)
    with torch.no_grad():
        xn = scaler.transform(full85).astype(np.float32)
        logits = model(torch.from_numpy(xn).to(device))
        probs = torch.softmax(logits, dim=1).cpu().numpy()
        preds = probs.argmax(axis=1)

    if not np.allclose(probs.sum(axis=1), 1.0, atol=1e-5):
        raise SystemExit("baseline probabilities do not sum to 1")
    for s, pr in zip(samples, preds):
        if int(pr) != int(s["label"]):
            raise SystemExit(f"source row {s['row']} is not MLP-correct: pred={int(pr)} label={s['label']}")

    # Canonical order: attack type order, then ascending source row.
    indexed = list(enumerate(samples))
    indexed.sort(key=lambda t: (ATTACK_TYPES.index(t[1]["attack_type"]), int(t[1]["row"])))
    counters = {t: 0 for t in ATTACK_TYPES}
    records = []
    for order_i, (src_i, s) in enumerate(indexed, start=1):
        at = s["attack_type"]
        counters[at] += 1
        row = int(s["row"])
        local_i = rows.index(row)  # rows has unique entries
        pred_id = int(preds[local_i])
        records.append({
            "sample_id": f"E5-{'PS' if at == 'PORTSCAN' else 'BF'}-{counters[at]:02d}",
            "manifest_order": order_i,
            "source_row": row,
            "source_group_id": str(s["group_hash"]),
            "attack_type": at,
            "original_label": CLASSES[int(y[row])],
            "original_label_id": int(y[row]),
            "baseline_prediction": CLASSES[pred_id],
            "baseline_prediction_id": pred_id,
            "baseline_correct": bool(pred_id == int(y[row])),
            "baseline_p_benign": float(probs[local_i, 0]),
            "baseline_p_true": float(probs[local_i, int(y[row])]),
            "protocol": PROTOCOL_NAMES[int(p[rows[local_i]])][0],
            "protocol_number": PROTOCOL_NAMES[int(p[rows[local_i]])][1],
            "protocol_name": PROTOCOL_NAMES[int(p[rows[local_i]])][2],
            "feature_hash": feature_hash(full85[local_i]),
            "split": "dev",
            "subset": "unassigned",
            "source_manifest_index": src_i,
        })
    if len(records) != 60 or len({r["sample_id"] for r in records}) != 60:
        raise SystemExit("sample_id generation failed")

    # Deterministic stratified pilot: within each class, order members by
    # ascending numeric group id and select the first PILOT_PER_CLASS of a
    # seeded permutation.
    rng = np.random.default_rng(PILOT_SEED)
    pilot_ids = set()
    for at in ATTACK_TYPES:
        members = [r for r in records if r["attack_type"] == at]
        members.sort(key=lambda r: int(r["source_group_id"]))
        if len(members) < PILOT_PER_CLASS:
            raise SystemExit(f"not enough {at} records for pilot")
        perm = rng.permutation(len(members))[:PILOT_PER_CLASS]
        chosen = [members[int(k)] for k in perm]
        pilot_ids.update(r["sample_id"] for r in chosen)
    for r in records:
        r["subset"] = "pilot12" if r["sample_id"] in pilot_ids else "dev48"
    pilot = [r for r in records if r["subset"] == "pilot12"]
    if len(pilot) != 12:
        raise SystemExit(f"expected 12 pilot rows, got {len(pilot)}")
    for at in ATTACK_TYPES:
        if sum(1 for r in pilot if r["attack_type"] == at) != PILOT_PER_CLASS:
            raise SystemExit("pilot stratification failed")

    created = now_utc()
    baseline_info = {
        "model": "05_NIDS/results/models/mlp_seed0.pt",
        "model_sha256": sha256_file(NIDS / "results" / "models" / "mlp_seed0.pt"),
        "scaler": "05_NIDS/results/models/mlp_scaler_seed0.joblib",
        "scaler_sha256": sha256_file(NIDS / "results" / "models" / "mlp_scaler_seed0.joblib"),
        "clean_predictions": "all 60 frozen samples are correctly classified by the seed0 MLP",
        "p_benign_definition": "softmax probability of class BENIGN (class id 0) from the clean seed0 MLP",
        "device": device,
        "no_test_predictions": True,
    }
    selection = {
        "source": "05_NIDS/outputs/E5/source/pilot60_source_S20261229.json",
        "source_sha256": sha256_file(SOURCE),
        "source_selection": "MLP-correct malicious flows; one row per unique group hash; random groups from seed0 dev",
        "source_note": "All 60 rows were generated by the legacy unique-group selection from seed0 dev (PortScan + BruteForce).",
        "canonical_order": "attack type order [PORTSCAN, BRUTE_FORCE], then ascending source_row; IDs are E5-PS-01..30 and E5-BF-01..30.",
        "pilot": {
            "seed": PILOT_SEED,
            "per_class": PILOT_PER_CLASS,
            "method": "For each class independently, sort the 30 members by ascending numeric source_group_id, draw np.random.default_rng(seed).permutation(30)[:6], mark the selected rows pilot12; the rest are dev48.",
            "n": 12,
        },
        "honesty_note": "The frozen 60 rows were all used in earlier legacy v1-v5 exploratory prompts. The new Prompt 1 uses pilot12 only in Stage 1; dev48 has not been used with the new Prompt 1. The test split has never been used for generation. This is not a claim that dev60 is a clean holdout with respect to all earlier exploratory work.",
        "test_set_used": False,
    }
    common = {
        "schema_version": "e5.manifest.v1",
        "created_utc": created,
        "split": "dev",
        "seed": SEED,
        "source_manifest": {"path": "05_NIDS/outputs/E5/source/pilot60_source_S20261229.json", "sha256": sha256_file(SOURCE)},
        "selection": selection,
        "baseline": baseline_info,
        "feature_hash_definition": "SHA-256 of 85 float32 values in C order, little-endian: 81 numeric features followed by 4 protocol one-hot columns (order Protocol_6, Protocol_17, Protocol_0, Protocol_1).",
        "test_set": {"generated": False, "evaluated": False, "note": "Stage 1 only; test rows were not used."},
    }

    def write_manifest(name, subset_records):
        json_path = OUTDIR / f"{name}.json"
        csv_path = OUTDIR / f"{name}.csv"
        meta = dict(common)
        meta["name"] = name
        meta["n"] = len(subset_records)
        meta["samples"] = subset_records
        json_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS, extrasaction="ignore")
            writer.writeheader()
            for r in subset_records:
                out = dict(r)
                out["baseline_correct"] = "true" if r["baseline_correct"] else "false"
                out["baseline_p_benign"] = repr(r["baseline_p_benign"])
                out["baseline_p_true"] = repr(r["baseline_p_true"])
                writer.writerow(out)
        print("saved", json_path, "n", len(subset_records))
        print("saved", csv_path)

    write_manifest("dev60", records)
    write_manifest("pilot12", pilot)
    print("baseline all correct; device", device)
    print("pilot ids", [r["sample_id"] for r in pilot])
    print("pilot rows", [r["source_row"] for r in pilot])


if __name__ == "__main__":
    main()
