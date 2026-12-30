# -*- coding: utf-8 -*-
"""E0 audit for the improved CICIDS2017 data (CNS 2022 release).

Reads the five raw CSVs in chunks, records raw labels / Attempted labels,
maps the main five-class task, counts invalid numeric values, and checks
duplicate feature vectors (hash-based; full 81 flow features + Protocol).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path
from collections import Counter

import numpy as np
import pandas as pd

ROOT = Path(r"F:\project\安全通论\end\05_NIDS")
RAW = ROOT / "data" / "raw" / "extracted"
OUT = ROOT / "results" / "json"
TAB = ROOT / "results" / "tables"
OUT.mkdir(parents=True, exist_ok=True)
TAB.mkdir(parents=True, exist_ok=True)

FILES = ["monday.csv", "tuesday.csv", "wednesday.csv", "thursday.csv", "friday.csv"]
MAIN_BASE = {
    "BENIGN": "BENIGN",
    "FTP-Patator": "BRUTE_FORCE",
    "SSH-Patator": "BRUTE_FORCE",
    "DoS GoldenEye": "DOS",
    "DoS Hulk": "DOS",
    "DoS Slowloris": "DOS",
    "DoS Slowhttptest": "DOS",
    "DDoS": "DDOS",
    "Portscan": "PORTSCAN",
}
CLASSES = ["BENIGN", "BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"]


def sha256(path, chunk=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def main():
    t_start = time.time()
    # zip hash / size
    zip_path = ROOT / "data" / "raw" / "CICIDS2017_improved.zip"
    audit = {
        "dataset": "Improved CIC-ID-2017 (CNS 2022)",
        "source_url": "https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip",
        "download_date": "2026-12-27",
        "zip_file": str(zip_path),
        "zip_size_bytes": zip_path.stat().st_size if zip_path.exists() else None,
        "zip_sha256": sha256(zip_path) if zip_path.exists() else None,
        "raw_files": {},
        "columns": None,
        "n_columns": None,
    }
    # read first file header
    head = pd.read_csv(RAW / FILES[0], nrows=2)
    cols = list(head.columns)
    audit["columns"] = cols
    audit["n_columns"] = len(cols)
    flow_cols = cols[8:-2]
    audit["n_flow_features"] = len(flow_cols)
    audit["flow_features"] = flow_cols
    audit["metadata_columns"] = cols[:8]
    audit["label_columns"] = cols[-2:]

    raw_label = Counter()
    raw_attempted = Counter()
    mapped_counts = Counter()
    excluded_counts = Counter()
    attempted_main = Counter()
    n_rows = 0
    n_missing_rows = 0
    n_inf_rows = 0
    n_invalid_rows = 0
    per_col_missing = Counter()
    per_col_inf = Counter()
    feature_sum = np.zeros(len(flow_cols), dtype=np.float64)
    feature_sumsq = np.zeros(len(flow_cols), dtype=np.float64)
    feature_min = np.full(len(flow_cols), np.inf)
    feature_max = np.full(len(flow_cols), -np.inf)
    n_finite = 0
    hash_list = []
    hash_label = []
    hash_proto = []
    hash_ok = True

    for fn in FILES:
        fp = RAW / fn
        file_rec = {"rows": 0, "sha256": sha256(fp), "size_bytes": fp.stat().st_size}
        chunk_iter = pd.read_csv(fp, chunksize=100_000, low_memory=False)
        for chunk in chunk_iter:
            file_rec["rows"] += len(chunk)
            n_rows += len(chunk)
            l = chunk["Label"].astype(str)
            a = chunk["Attempted Category"].astype(str)
            raw_label.update(l.tolist())
            raw_attempted.update(a.tolist())

            # main five-class mapping
            base = l.str.replace(" - Attempted", "", regex=False)
            is_att = l.str.endswith(" - Attempted")
            # target labels: selected bases; others excluded
            sel = base.isin(MAIN_BASE.keys()) | (l == "BENIGN")
            raw_sel = l[sel]
            base_sel = base[sel]
            att_sel = is_att[sel]
            mapped = base_sel.map(MAIN_BASE)
            mapped = mapped.mask(att_sel, "BENIGN")
            mapped_counts.update(mapped.tolist())
            attempted_main.update(raw_sel[att_sel].tolist())
            excluded_counts.update(l[~sel].tolist())

            # numeric coercion / missing / inf
            X = chunk[flow_cols].apply(pd.to_numeric, errors="coerce")
            miss = X.isna()
            inf = np.isinf(X.to_numpy(dtype=np.float64))
            n_missing_rows += int(miss.any(axis=1).sum())
            n_inf_rows += int(inf.any(axis=1).sum())
            n_invalid_rows += int((miss.any(axis=1).to_numpy() | inf.any(axis=1)).sum())
            per_col_missing.update({c: int(miss[c].sum()) for c in flow_cols})
            per_col_inf.update({c: int(inf[:, i].sum()) for i, c in enumerate(flow_cols)})

            # finite main-class rows only for feature stats and hashes
            finite_mask = (~miss.any(axis=1)).to_numpy() & (~inf.any(axis=1))
            main_mask = sel.to_numpy() & finite_mask
            if main_mask.any():
                Xf = X.loc[main_mask].to_numpy(dtype=np.float64)
                feature_sum += Xf.sum(axis=0)
                feature_sumsq += (Xf * Xf).sum(axis=0)
                feature_min = np.minimum(feature_min, Xf.min(axis=0))
                feature_max = np.maximum(feature_max, Xf.max(axis=0))
                n_finite += Xf.shape[0]
                # duplicate hash: all flow features + Protocol (as int)
                if hash_ok:
                    try:
                        hf = X.loc[main_mask].astype("float64").copy()
                        hf["Protocol"] = pd.to_numeric(chunk.loc[main_mask, "Protocol"], errors="coerce").astype("Int64")
                        hh = pd.util.hash_pandas_object(hf, index=False).to_numpy()
                        hash_list.append(hh.astype(np.uint64))
                        hash_label.append(mapped.loc[main_mask].to_numpy(dtype=object))
                        hash_proto.append(hf["Protocol"].to_numpy(dtype=object))
                    except Exception as e:
                        print("hash failed:", repr(e), flush=True)
                        hash_ok = False
        audit["raw_files"][fn] = file_rec
        print(fn, file_rec["rows"], "rows, label unique", len(set(l)), flush=True)

    audit["n_rows"] = n_rows
    audit["raw_label_counts"] = dict(raw_label.most_common())
    audit["raw_attempted_counts"] = dict(raw_attempted.most_common())
    audit["mapped_five_class_counts"] = {c: int(mapped_counts.get(c, 0)) for c in CLASSES}
    audit["mapped_total"] = int(sum(mapped_counts.values()))
    audit["excluded_raw_label_counts"] = dict(excluded_counts.most_common())
    audit["excluded_total"] = int(sum(excluded_counts.values()))
    audit["attempted_selected_raw_counts"] = dict(attempted_main.most_common())
    audit["missing"] = {"rows_with_any_missing": n_missing_rows, "rows_with_any_inf": n_inf_rows,
                        "rows_with_any_invalid": n_invalid_rows,
                        "per_column_missing": dict(per_col_missing), "per_column_inf": dict(per_col_inf)}
    audit["finite_main_rows"] = int(n_finite)
    if n_finite:
        mean = feature_sum / n_finite
        var = np.maximum(feature_sumsq / n_finite - mean * mean, 0)
        audit["feature_stats"] = {
            c: {"mean": float(mean[i]), "std": float(np.sqrt(var[i])), "min": float(feature_min[i]),
                "max": float(feature_max[i])}
            for i, c in enumerate(flow_cols)
        }
    # duplicate counts
    if hash_ok and hash_list:
        allh = np.concatenate(hash_list)
        all_lab = np.concatenate(hash_label)
        # Cross-file / within all: exact duplicate feature vectors (ignoring id etc.)
        uniq, counts = np.unique(allh, return_counts=True)
        audit["duplicate_audit"] = {
            "n_main_rows_hashed": int(len(allh)),
            "n_unique_feature_vectors": int(len(uniq)),
            "duplicate_rows": int(len(allh) - len(uniq)),
            "n_hashes_with_multiple": int((counts > 1).sum()),
            "max_group_size": int(counts.max()) if len(counts) else 0,
        }
        # conflicts: same feature vector with >1 label
        dfh = pd.DataFrame({"h": allh, "y": all_lab})
        un = dfh.groupby("h")["y"].nunique()
        audit["duplicate_audit"]["n_hashes_with_label_conflict"] = int((un > 1).sum())
        audit["duplicate_audit"]["note"] = "hash_pandas_object over 81 flow features + Protocol; hashes are 64-bit (collision probability negligible)"
        # save per-hash labels for split grouping later (small enough)
        np.save(ROOT / "data" / "raw" / "feature_hash_uint64.npy", allh)
        np.save(ROOT / "data" / "raw" / "feature_hash_label.npy", all_lab)
    else:
        audit["duplicate_audit"] = {"error": "hashing disabled"}
    audit["elapsed_sec"] = round(time.time() - t_start, 1)
    with open(OUT / "E0_dataset_audit.json", "w", encoding="utf-8") as f:
        json.dump(audit, f, ensure_ascii=False, indent=2)
    # label count table
    pd.DataFrame([
        {"label": k, "count": v} for k, v in audit["raw_label_counts"].items()
    ]).to_csv(TAB / "E0_raw_label_counts.csv", index=False, encoding="utf-8-sig")
    pd.DataFrame([
        {"class": k, "count": v} for k, v in audit["mapped_five_class_counts"].items()
    ]).to_csv(TAB / "E0_mapped_five_class_counts.csv", index=False, encoding="utf-8-sig")
    print(json.dumps({k: audit[k] for k in ["n_rows", "n_columns", "n_flow_features",
                                            "mapped_five_class_counts", "excluded_total",
                                            "attempted_selected_raw_counts", "finite_main_rows",
                                            "missing", "duplicate_audit", "elapsed_sec"]},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
