# -*- coding: utf-8 -*-
"""Group-aware stratified 70/15/15 splits (5 seeds) for the improved CICIDS2017 data.

Rows with identical feature vectors (group_hash) are kept in one split.
Groups with conflicting labels are excluded from all splits and reported.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(r"F:\project\安全通论\end\05_NIDS")
PROC = ROOT / "data" / "processed"
SPL = ROOT / "data" / "splits"
SPL.mkdir(parents=True, exist_ok=True)
CLASSES = ["BENIGN", "BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"]


def main():
    y = np.load(PROC / "y.npy")
    gh = np.load(PROC / "group_hash.npy")
    n = len(y)
    # unique label per group, detect conflicts
    order = np.argsort(gh, kind="stable")
    gh_s = gh[order]
    y_s = y[order]
    # boundaries of equal-hash groups
    starts = np.r_[0, np.flatnonzero(gh_s[1:] != gh_s[:-1]) + 1]
    ends = np.r_[starts[1:], n]
    conflict_groups = []
    for s, e in zip(starts, ends):
        if len(np.unique(y_s[s:e])) > 1:
            conflict_groups.append(gh_s[s])
    conflict_set = np.array(conflict_groups, dtype=np.uint64)
    val = ~np.isin(gh, conflict_set)
    n_conf = int((~val).sum())
    print("rows", n, "valid", int(val.sum()), "conflict_rows", n_conf, "conflict_groups", len(conflict_set), flush=True)
    # per-class group sizes on valid rows
    meta = {"n_rows": int(n), "n_valid_rows": int(val.sum()), "n_dropped_conflict_rows": n_conf,
            "n_conflict_groups": int(len(conflict_set)), "classes": CLASSES, "seeds": {}}
    for seed in range(5):
        rng = np.random.default_rng(seed)
        idx_train, idx_dev, idx_test = [], [], []
        for ci, cname in enumerate(CLASSES):
            idx = np.flatnonzero(val & (y == ci))
            if len(idx) == 0:
                continue
            u, cnt = np.unique(gh[idx], return_counts=True)
            perm = rng.permutation(len(u))
            u = u[perm]
            cnt = cnt[perm]
            # greedy allocation of atomic groups to hit 70/15/15 row counts
            total = cnt.sum()
            targets = np.array([0.70, 0.15, 0.15]) * total
            cur = np.zeros(3, dtype=np.int64)
            assign = np.empty(len(u), dtype=np.int8)
            for i, c in enumerate(cnt):
                # choose split with largest remaining relative deficit
                deficit = (targets - cur) / np.maximum(targets, 1)
                j = int(np.argmax(deficit))
                assign[i] = j
                cur[j] += c
            # map group hash -> row indices for this class
            for j, bucket in enumerate([idx_train, idx_dev, idx_test]):
                gsel = u[assign == j]
                if len(gsel):
                    rowsel = idx[np.isin(gh[idx], gsel)]
                    bucket.append(rowsel)
            print(f"seed {seed} {cname} total {total} -> {cur.tolist()}", flush=True)
        tr = np.sort(np.concatenate(idx_train)) if idx_train else np.array([], dtype=np.int64)
        dv = np.sort(np.concatenate(idx_dev)) if idx_dev else np.array([], dtype=np.int64)
        te = np.sort(np.concatenate(idx_test)) if idx_test else np.array([], dtype=np.int64)
        # sanity: no group overlap
        assert len(np.intersect1d(gh[tr], gh[dv])) == 0
        assert len(np.intersect1d(gh[tr], gh[te])) == 0
        assert len(np.intersect1d(gh[dv], gh[te])) == 0
        np.savez_compressed(SPL / f"split_seed{seed}.npz", train=tr.astype(np.int32),
                            dev=dv.astype(np.int32), test=te.astype(np.int32))
        def cnts(ix):
            return {CLASSES[i]: int((y[ix] == i).sum()) for i in range(len(CLASSES))}
        meta["seeds"][str(seed)] = {"n_train": int(len(tr)), "n_dev": int(len(dv)), "n_test": int(len(te)),
                                    "counts_train": cnts(tr), "counts_dev": cnts(dv), "counts_test": cnts(te)}
    np.save(PROC / "valid_rows_excluding_conflicts.npy", val)
    with open(ROOT / "results" / "json" / "E1_splits_summary.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    print(json.dumps(meta["seeds"]["0"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
