# -*- coding: utf-8 -*-
"""Clean and pack the main five-class improved CICIDS2017 dataset.

Outputs (data/processed):
  X_flow.npy      float32 (n, 81)   F1 numeric flow features
  protocol.npy    uint8             0=6,1=17,2=0,3=1 (one-hot later)
  y.npy           int8              BENIGN,BRUTE_FORCE,DOS,DDOS,PORTSCAN
  attempted.npy   bool              original " - Attempted"
  src_port.npy / dst_port.npy uint16
  file_code.npy   uint8; sample_id.npy int32
  group_hash.npy  uint64            hash of 81 flow features + Protocol
  feature_names.json / meta.json
"""
from __future__ import annotations

import hashlib
import json
import time
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(r"F:\project\安全通论\end\05_NIDS")
RAW = ROOT / "data" / "raw" / "extracted"
OUT = ROOT / "data" / "processed"
OUT.mkdir(parents=True, exist_ok=True)
FILES = ["monday.csv", "tuesday.csv", "wednesday.csv", "thursday.csv", "friday.csv"]
MAIN_BASE = {
    "BENIGN": "BENIGN", "FTP-Patator": "BRUTE_FORCE", "SSH-Patator": "BRUTE_FORCE",
    "DoS GoldenEye": "DOS", "DoS Hulk": "DOS", "DoS Slowloris": "DOS", "DoS Slowhttptest": "DOS",
    "DDoS": "DDOS", "Portscan": "PORTSCAN",
}
CLASSES = ["BENIGN", "BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"]
PROTO_MAP = {"6": 0, "17": 1, "0": 2, "1": 3}
N_MAX = 2021253


def main():
    t0 = time.time()
    head = pd.read_csv(RAW / FILES[0], nrows=2)
    cols = list(head.columns)
    flow_cols = cols[8:-2]
    d = len(flow_cols)
    # allocate memmaps with the audit's finite-main-row count
    X = np.lib.format.open_memmap(OUT / "X_flow.npy", mode="w+", dtype="float32", shape=(N_MAX, d))
    proto = np.lib.format.open_memmap(OUT / "protocol.npy", mode="w+", dtype="uint8", shape=(N_MAX,))
    y = np.lib.format.open_memmap(OUT / "y.npy", mode="w+", dtype="int8", shape=(N_MAX,))
    attempted = np.lib.format.open_memmap(OUT / "attempted.npy", mode="w+", dtype="bool", shape=(N_MAX,))
    src_port = np.lib.format.open_memmap(OUT / "src_port.npy", mode="w+", dtype="uint16", shape=(N_MAX,))
    dst_port = np.lib.format.open_memmap(OUT / "dst_port.npy", mode="w+", dtype="uint16", shape=(N_MAX,))
    file_code = np.lib.format.open_memmap(OUT / "file_code.npy", mode="w+", dtype="uint8", shape=(N_MAX,))
    sample_id = np.lib.format.open_memmap(OUT / "sample_id.npy", mode="w+", dtype="int32", shape=(N_MAX,))
    group_hash = np.lib.format.open_memmap(OUT / "group_hash.npy", mode="w+", dtype="uint64", shape=(N_MAX,))
    pos = 0
    counts = Counter()
    skipped_invalid = 0
    skipped_excluded = 0
    hash_conflict_inputs = 0
    for fi, fn in enumerate(FILES):
        fp = RAW / fn
        for chunk in pd.read_csv(fp, chunksize=100_000, low_memory=False):
            l = chunk["Label"].astype(str)
            att = l.str.endswith(" - Attempted")
            base = l.str.replace(" - Attempted", "", regex=False)
            sel = base.isin(MAIN_BASE.keys()) | (l == "BENIGN")
            excluded = int((~sel).sum())
            skipped_excluded += excluded
            if not sel.any():
                continue
            ch2 = chunk.loc[sel].copy()
            raw_lab = l.loc[sel]
            att2 = att.loc[sel].to_numpy()
            base2 = base.loc[sel]
            mapped = base2.map(MAIN_BASE)
            mapped = mapped.mask(att2, "BENIGN")
            Xc = ch2[flow_cols].apply(pd.to_numeric, errors="coerce")
            miss = Xc.isna().any(axis=1).to_numpy()
            inf = np.isinf(Xc.to_numpy(dtype=np.float64)).any(axis=1)
            valid = ~(miss | inf)
            skipped_invalid += int((~valid).sum())
            if not valid.any():
                continue
            Xv = Xc.loc[valid].to_numpy(dtype=np.float32)
            yv = mapped.loc[valid].map({c: i for i, c in enumerate(CLASSES)}).to_numpy(dtype=np.int8)
            n = len(Xv)
            X[pos:pos + n] = Xv
            proto[pos:pos + n] = pd.to_numeric(ch2.loc[valid, "Protocol"], errors="coerce").fillna(-1).astype(int).map(lambda z: PROTO_MAP.get(str(z), 255)).to_numpy(dtype=np.uint8)
            y[pos:pos + n] = yv
            attempted[pos:pos + n] = att2[valid]
            src_port[pos:pos + n] = pd.to_numeric(ch2.loc[valid, "Src Port"], errors="coerce").fillna(0).astype(int).clip(0, 65535).to_numpy(dtype=np.uint16)
            dst_port[pos:pos + n] = pd.to_numeric(ch2.loc[valid, "Dst Port"], errors="coerce").fillna(0).astype(int).clip(0, 65535).to_numpy(dtype=np.uint16)
            file_code[pos:pos + n] = fi
            sample_id[pos:pos + n] = pd.to_numeric(ch2.loc[valid, "id"], errors="coerce").fillna(0).astype(int).to_numpy(dtype=np.int32)
            # duplicate hash: 81 flow features + Protocol
            hf = Xc.loc[valid].copy()
            hf["Protocol"] = pd.to_numeric(ch2.loc[valid, "Protocol"], errors="coerce").fillna(-1).astype("int64")
            hh = pd.util.hash_pandas_object(hf.astype("float64"), index=False).to_numpy().astype(np.uint64)
            group_hash[pos:pos + n] = hh
            pos += n
            counts.update(mapped.loc[valid].tolist())
        print("processed", fn, "total rows", pos, flush=True)
    if pos != N_MAX:
        print("WARNING pos", pos, "!= N_MAX", N_MAX)
    # close memmaps before replacing files on Windows
    del X, proto, y, attempted, src_port, dst_port, file_code, sample_id, group_hash
    import gc
    gc.collect()
    # trim arrays to actual pos
    np.save(OUT / "X_flow_trim.npy", np.array(np.load(OUT / "X_flow.npy", mmap_mode="r")[:pos], dtype=np.float32))
    for name, dt in [("protocol", "uint8"), ("y", "int8"), ("attempted", "bool"),
                     ("src_port", "uint16"), ("dst_port", "uint16"), ("file_code", "uint8"),
                     ("sample_id", "int32"), ("group_hash", "uint64")]:
        np.save(OUT / f"{name}_trim.npy", np.array(np.load(OUT / f"{name}.npy", mmap_mode="r")[:pos], dtype=dt))
    for old, new in [("X_flow", "X_flow"), ("protocol", "protocol"), ("y", "y"), ("attempted", "attempted"),
                     ("src_port", "src_port"), ("dst_port", "dst_port"), ("file_code", "file_code"),
                     ("sample_id", "sample_id"), ("group_hash", "group_hash")]:
        p = OUT / f"{new}.npy"
        q = OUT / f"{old}_trim.npy"
        if q.exists():
            q.replace(p)
    # duplicate stats on saved group hash + y
    gh = np.load(OUT / "group_hash.npy", mmap_mode="r")
    yy = np.load(OUT / "y.npy", mmap_mode="r")
    uniq, dupcounts = np.unique(np.array(gh), return_counts=True)
    dup_rows = int(len(gh) - len(uniq))
    # conflicts: group by hash and check unique labels
    dft = pd.DataFrame({"h": np.array(gh), "y": np.array(yy)})
    conflict = int((dft.groupby("h")["y"].nunique() > 1).sum())
    dup = {"n_rows": int(pos), "n_unique_feature_vectors": int(len(uniq)),
           "duplicate_rows": dup_rows, "n_hashes_with_multiple": int((dupcounts > 1).sum()),
           "max_group_size": int(dupcounts.max()) if len(dupcounts) else 0,
           "n_hashes_with_label_conflict": conflict,
           "note": "64-bit hash over 81 flow features + Protocol; duplicate rows are kept; group_hash is for group-aware splitting"}
    meta = {"classes": CLASSES, "feature_names": flow_cols, "n_features": d,
            "protocol_map": PROTO_MAP, "n_rows": int(pos), "counts": dict(counts),
            "skipped_invalid": int(skipped_invalid), "skipped_excluded": int(skipped_excluded),
            "duplicate": dup, "elapsed_sec": round(time.time() - t0, 1)}
    with open(OUT / "feature_names.json", "w", encoding="utf-8") as f:
        json.dump(flow_cols, f, ensure_ascii=False, indent=2)
    with open(OUT / "meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    with open(ROOT / "results" / "json" / "E0_duplicate_audit.json", "w", encoding="utf-8") as f:
        json.dump(dup, f, ensure_ascii=False, indent=2)
    print(json.dumps(meta, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
