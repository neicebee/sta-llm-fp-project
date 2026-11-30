"""HC48 dataset loading and result-file I/O (stdlib only)."""
import csv
import hashlib
import os
from pathlib import Path

from . import config


def read_csv(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def write_csv(path, rows, fields):
    """Atomic write so an interrupted run never leaves a half-written file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    os.replace(tmp, path)


def load_dataset(path=None):
    """48 HC48 rows; ground_truth becomes bool and the code hash is checked."""
    rows = read_csv(path or config.DATASET_CSV)
    for r in rows:
        r["ground_truth"] = {"true": True, "false": False}[r["ground_truth"].strip().lower()]
        if hashlib.sha256(r["code"].encode("utf-8")).hexdigest() != r["source_sha256"]:
            raise ValueError(f"{r['case_id']}: code hash mismatch")
    if len(rows) != 48 or len({r["case_id"] for r in rows}) != 48:
        raise ValueError("HC48 must contain case-01..case-48 exactly once")
    return rows
