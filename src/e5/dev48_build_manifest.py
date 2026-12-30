# -*- coding: utf-8 -*-
"""Derive the frozen dev48 manifest as dev60 minus the frozen pilot12."""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from dev48_common import (
    E5, MANIFESTS, DEV48_MANIFEST, DEV48_MANIFEST_CSV, now_utc, rel,
)
from stage2_executor import sha256_file

DEV60 = MANIFESTS / "dev60.json"
PILOT12 = MANIFESTS / "pilot12.json"
DEV60_CSV = E5 / "manifests" / "dev60.csv"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    if (DEV48_MANIFEST.exists() or DEV48_MANIFEST_CSV.exists()) and not args.force:
        raise SystemExit("dev48 manifest already exists; use --force to rebuild")

    dev60 = json.loads(DEV60.read_text(encoding="utf-8"))
    pilot = json.loads(PILOT12.read_text(encoding="utf-8"))
    if dev60.get("split") != "dev" or pilot.get("split") != "dev":
        raise SystemExit("dev60/pilot12 must be dev manifests")
    samples = [dict(s) for s in dev60["samples"] if s.get("subset") == "dev48"]
    pilot_ids = {s["sample_id"] for s in pilot["samples"]}
    ids = {s["sample_id"] for s in samples}
    if len(samples) != 48 or len(ids) != 48:
        raise SystemExit(f"dev48 must have 48 unique samples, got {len(samples)} / {len(ids)}")
    if ids & pilot_ids:
        raise SystemExit("dev48 overlaps pilot12")
    if ids | pilot_ids != {s["sample_id"] for s in dev60["samples"]}:
        raise SystemExit("dev48 + pilot12 does not equal dev60")
    if any(s.get("split") != "dev" for s in samples):
        raise SystemExit("dev48 contains non-dev samples")
    by_class = {}
    for s in samples:
        by_class[s["attack_type"]] = by_class.get(s["attack_type"], 0) + 1
    if by_class != {"PORTSCAN": 24, "BRUTE_FORCE": 24}:
        raise SystemExit(f"unexpected dev48 class counts: {by_class}")

    out = {
        "schema_version": dev60.get("schema_version"),
        "created_utc": now_utc(),
        "split": "dev",
        "seed": dev60.get("seed"),
        "source_manifest": dev60.get("source_manifest"),
        "selection": {
            "rule": "dev60 samples with subset == 'dev48'; frozen complement of pilot12",
            "derived_from": rel(DEV60),
            "derived_from_sha256": sha256_file(DEV60),
            "pilot12_manifest": rel(PILOT12),
            "pilot12_manifest_sha256": sha256_file(PILOT12),
            "note": "dev48 is the held-out part of the new-protocol pilot partition; it was never used with the new Prompt 1/2. All 60 rows were used by earlier legacy v1-v5 exploratory prompts.",
        },
        "baseline": dev60.get("baseline"),
        "feature_hash_definition": dev60.get("feature_hash_definition"),
        "test_set": dev60.get("test_set"),
        "name": "dev48",
        "n": len(samples),
        "samples": samples,
    }
    MANIFESTS.mkdir(parents=True, exist_ok=True)
    DEV48_MANIFEST.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    with open(DEV60_CSV, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = reader.fieldnames
        rows = [r for r in reader if r.get("sample_id") in ids]
    if len(rows) != 48:
        raise SystemExit(f"dev60.csv dev48 rows mismatch: {len(rows)}")
    with open(DEV48_MANIFEST_CSV, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print("saved", DEV48_MANIFEST, DEV48_MANIFEST_CSV)
    print("n", len(samples), "classes", by_class)
    print("json_sha256", sha256_file(DEV48_MANIFEST))


if __name__ == "__main__":
    main()
