from pathlib import Path
import json

ROOT = Path(r"F:\project\安全通论\end\05_NIDS")
j = json.load(open(ROOT / "results" / "json" / "E0_dataset_audit.json", encoding="utf-8"))
p = ROOT / "appendix" / "checksums.txt"
with open(p, "w", encoding="utf-8") as f:
    f.write("SHA-256 of CNS 2022 improved CICIDS2017 zip and raw CSVs\n")
    f.write(f"zip  {j['zip_sha256']}  {j['zip_size_bytes']} bytes  data/raw/CICIDS2017_improved.zip\n")
    for k, v in j["raw_files"].items():
        f.write(f"{k}  {v['sha256']}  {v['size_bytes']} bytes  {v['rows']} rows\n")
print(p.read_text(encoding="utf-8"))
