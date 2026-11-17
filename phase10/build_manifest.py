"""Merges the training and held-out per-dataset manifest fragments (written
by extract_multi_incident_data.py / extract_heldout_incident_data.py) into
the single app/data/manifest.json the app reads. Run after both extraction
scripts."""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
from pathlib import Path

DATA_DIR = Path(str(FORENSIQ_ROOT / "phase10/app/data"))

with open(DATA_DIR / "_manifest_training.json", encoding="utf-8") as f:
    training = json.load(f)
with open(DATA_DIR / "_manifest_heldout.json", encoding="utf-8") as f:
    heldout = json.load(f)

manifest = {"incidents": training + heldout}
with open(DATA_DIR / "manifest.json", "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=1)

print(f"manifest.json: {len(training)} training + {len(heldout)} held-out = {len(training) + len(heldout)} incidents")
