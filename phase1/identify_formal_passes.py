import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json

MANIFEST_PATH = str(FORENSIQ_ROOT / "phase1/campaign-manifest.jsonl")

with open(MANIFEST_PATH) as f:
    lines = f.readlines()

# Anchor line numbers (1-indexed, matching what was used live to track each
# formal target): full counted from line 386 (the clean full:6 baseline) plus
# the line 705 full:1 makeup run; contained/recon counted from line 758
# onward (the first --require-genuine invocation), across all subsequent
# --require-genuine segments through campaign end.
FULL_ANCHOR = 386
CONTAINED_RECON_ANCHOR = 758

TARGETS = {"full": 6, "contained": 10, "recon": 8}

formal_pass_ids = {"full": [], "contained": [], "recon": []}

for i, line in enumerate(lines, start=1):
    rec = json.loads(line)
    if rec.get("event") != "pass_end":
        continue
    itype = rec.get("incident_type")
    if itype not in TARGETS:
        continue

    if itype == "full" and i < FULL_ANCHOR:
        continue
    if itype in ("contained", "recon") and i < CONTAINED_RECON_ANCHOR:
        continue

    if len(formal_pass_ids[itype]) >= TARGETS[itype]:
        continue  # already have enough genuine ones for this type

    is_genuine = all(t["detonate_ok"] for t in rec["results"])
    if is_genuine:
        formal_pass_ids[itype].append(rec["pass_id"])

print("=== Formal genuine pass counts (should match targets exactly) ===")
for t, target in TARGETS.items():
    print(f"{t}: {len(formal_pass_ids[t])} / {target}")

print()
print("=== Pass IDs ===")
for t in TARGETS:
    for pid in formal_pass_ids[t]:
        print(f"{t}: {pid}")

with open(str(FORENSIQ_ROOT / "phase1/ct-logs-final/formal-pass-ids.json"), "w") as f:
    json.dump(formal_pass_ids, f, indent=2)
print("\nSaved to phase1\\ct-logs-final\\formal-pass-ids.json")
