# -*- coding: utf-8 -*-
"""E2: XGBoost feature dependence and feature-group ablations.

Uses seed 0, same capped training set as E1 (300k BENIGN + all target attacks).
Outputs results/json/E2_feature_analysis.json and tables.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
import argparse

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, accuracy_score, classification_report, confusion_matrix, precision_recall_fscore_support
from sklearn.inspection import permutation_importance
from xgboost import XGBClassifier

ROOT = Path(r"F:\project\安全通论\end\05_NIDS")
PROC = ROOT / "data" / "processed"
SPL = ROOT / "data" / "splits"
OUTJ = ROOT / "results" / "json"
OUTT = ROOT / "results" / "tables"
CLASSES = ["BENIGN", "BRUTE_FORCE", "DOS", "DDOS", "PORTSCAN"]


def names(mode="F1"):
    nn = json.load(open(PROC / "feature_names.json", encoding="utf-8"))
    nn = nn + ["Protocol_6", "Protocol_17", "Protocol_0", "Protocol_1"]
    if mode == "F2":
        nn += ["Src Port", "Dst Port"]
    return nn


def build(mode, idx, X, p, sp, dp):
    x = np.asarray(X[idx], dtype=np.float32)
    oh = np.eye(4, dtype=np.float32)[p[idx]]
    parts = [x, oh]
    if mode == "F2":
        parts += [sp[idx].astype(np.float32)[:, None], dp[idx].astype(np.float32)[:, None]]
    return np.hstack(parts)


def cap(idx, y, seed=0, cap=300000):
    rng = np.random.default_rng(seed + 1000)
    b = idx[y[idx] == 0]
    a = idx[y[idx] != 0]
    if len(b) <= cap:
        return np.sort(idx)
    return np.sort(np.concatenate([rng.choice(b, cap, replace=False), a]))


def eval_metrics(yte, pred):
    p, r, f, s = precision_recall_fscore_support(yte, pred, labels=list(range(5)), zero_division=0)
    return {
        "accuracy": float(accuracy_score(yte, pred)),
        "macro_f1": float(f1_score(yte, pred, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(yte, pred, average="weighted", zero_division=0)),
        "benign_fpr": float((pred[yte == 0] != 0).mean()),
        "per_class": {c: {"precision": float(p[i]), "recall": float(r[i]), "f1": float(f[i]), "support": int(s[i])}
                      for i, c in enumerate(CLASSES)},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()
    seed = args.seed
    X = np.load(PROC / "X_flow.npy", mmap_mode="r")
    p = np.load(PROC / "protocol.npy")
    y = np.load(PROC / "y.npy")
    sp = np.load(PROC / "src_port.npy")
    dp = np.load(PROC / "dst_port.npy")
    split = np.load(SPL / f"split_seed{seed}.npz")
    tr = cap(split["train"], y, seed, 300000)
    te = split["test"]
    ytr, yte = y[tr].astype(np.int64), y[te].astype(np.int64)
    res = {"seed": seed, "train_n": int(len(tr)), "test_n": int(len(te)), "experiments": {},
           "classes": CLASSES}
    all_names = names("F1") + ["Src Port", "Dst Port"]
    res["all_feature_names"] = all_names
    f1 = build("F1", tr, X, p, sp, dp)
    te1 = build("F1", te, X, p, sp, dp)
    f2tr = build("F2", tr, X, p, sp, dp)
    f2te = build("F2", te, X, p, sp, dp)
    base_names = names("F1")
    rate_idx = [i for i, n in enumerate(base_names) if ("/s" in n or "Rate" in n)]
    flag_idx = [i for i, n in enumerate(base_names) if ("Flag" in n)]
    time_idx = [i for i, n in enumerate(base_names) if any(k in n for k in ["IAT", "Duration", "Time", "Active", "Idle"])]
    proto_idx = list(range(81, 85))
    groups = {
        "F1": [],
        "F2_add_ports": [],
        "drop_protocol": proto_idx,
        "drop_tcp_flags": flag_idx,
        "drop_rates": rate_idx,
        "drop_time_iat": time_idx,
    }
    def fit_eval(name, Xtr, Xte, fnames):
        t0 = time.time()
        clf = XGBClassifier(n_estimators=100, max_depth=6, learning_rate=0.1, subsample=0.8,
                            colsample_bytree=0.8, tree_method="hist", n_jobs=8,
                            random_state=seed, eval_metric="mlogloss", device="cuda")
        clf.fit(Xtr, ytr)
        pred = clf.predict(Xte)
        m = eval_metrics(yte, pred)
        m["train_time_sec"] = round(time.time() - t0, 1)
        m["n_features"] = len(fnames)
        res["experiments"][name] = m
        if name == "F1":
            res["xgb_feature_importance_gain"] = {
                f: float(v) for f, v in sorted(zip(fnames, clf.feature_importances_), key=lambda z: -z[1])
            }
        print(name, "acc", round(m["accuracy"], 6), "macroF1", round(m["macro_f1"], 6),
              "FPR", round(m["benign_fpr"], 6), "time", m["train_time_sec"], flush=True)
        with open(OUTJ / f"E2_feature_analysis_seed{seed}.json", "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=2)
        return clf
    # F1 and gain importance
    f1_model = fit_eval("F1", f1, te1, base_names)
    # F2
    fit_eval("F2_add_ports", f2tr, f2te, all_names)
    # group ablations on F1
    for name in ["drop_protocol", "drop_tcp_flags", "drop_rates", "drop_time_iat"]:
        drop = set(groups[name])
        keep = [i for i in range(len(base_names)) if i not in drop]
        fit_eval(name, f1[:, keep], te1[:, keep], [base_names[i] for i in keep])
    # Permutation importance on a stratified sample of test (100 per class -> 500)
    rng = np.random.default_rng(0)
    sample = []
    for ci in range(5):
        ids = np.flatnonzero(yte == ci)
        sample.append(rng.choice(ids, size=min(100, len(ids)), replace=False))
    sidx = np.concatenate(sample)
    Xs = te1[sidx]
    ys = yte[sidx]
    # use macro F1 scorer; fixed model
    print("permutation sample", Xs.shape, flush=True)
    f1_model.get_booster().set_param({"device": "cpu"})
    pi = permutation_importance(f1_model, Xs, ys, scoring="f1_macro", n_repeats=2,
                                random_state=seed, n_jobs=1)
    perm = sorted([{"feature": base_names[i], "mean": float(pi.importances_mean[i]),
                    "std": float(pi.importances_std[i])} for i in range(len(base_names))],
                  key=lambda d: -d["mean"])
    res["permutation_importance_sample"] = {"n": int(len(sidx)), "n_repeats": 2, "scoring": "f1_macro",
                                            "top": perm}
    res["elapsed_sec"] = None
    with open(OUTJ / f"E2_feature_analysis_seed{seed}.json", "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2)
    # tables
    rows = []
    for name, m in res["experiments"].items():
        rows.append({"experiment": name, "n_features": m["n_features"], "accuracy": m["accuracy"],
                     "macro_f1": m["macro_f1"], "weighted_f1": m["weighted_f1"], "benign_fpr": m["benign_fpr"],
                     "train_time_sec": m["train_time_sec"]})
    pd.DataFrame(rows).to_csv(OUTT / f"E2_feature_group_ablation_seed{seed}.csv", index=False, encoding="utf-8-sig")
    pd.DataFrame(perm).to_csv(OUTT / f"E2_permutation_importance_seed{seed}.csv", index=False, encoding="utf-8-sig")
    print(json.dumps({k: {kk: vv for kk, vv in v.items() if kk in ["accuracy", "macro_f1", "benign_fpr", "n_features", "train_time_sec"]} for k, v in res["experiments"].items()}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
