#!/usr/bin/env python3
"""Timing/overhead benchmark for the 6 new Phase 8 seals, same methodology
as benchmark_sealing.py (canonicalize/hash/sign timed separately, N_REPEATS
repeats against a throwaway temp ledger reset before each repeat -- never
touches the real custody_ledger.jsonl)."""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[2])
import hashlib
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase7/forensiq_phase7"))
import custody
from keys import keygen

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))

from seal_phase8 import STAGES

TEMP_LEDGER_PATH = Path(str(FORENSIQ_ROOT / "phase7/forensiq_phase7/_benchmark_phase8_temp_ledger.jsonl"))
N_REPEATS = 20
private_key = keygen.load_private_key()

print(f"{'stage':40s} {'n_bytes':>10s} {'canon+hash(ms)':>16s} {'sign(ms)':>10s} {'full_seal(ms)':>15s}")
for idx, name, payload in STAGES:
    n_bytes = len(custody.canonicalize(payload))
    canon_times, hash_times, sign_times, full_times = [], [], [], []
    for _ in range(N_REPEATS):
        t0 = time.perf_counter()
        canon_bytes = custody.canonicalize(payload)
        t1 = time.perf_counter()
        _ = hashlib.sha256(canon_bytes).hexdigest()
        t2 = time.perf_counter()
        canon_times.append((t1 - t0) * 1000)
        hash_times.append((t2 - t1) * 1000)

    stage_hash = custody.compute_stage_output_hash(payload)
    chain_hash = custody.compute_chain_hash("0" * 64, stage_hash)
    for _ in range(N_REPEATS):
        t0 = time.perf_counter()
        _ = custody.sign_chain_hash(private_key, chain_hash)
        t1 = time.perf_counter()
        sign_times.append((t1 - t0) * 1000)

    for _ in range(N_REPEATS):
        if TEMP_LEDGER_PATH.exists():
            TEMP_LEDGER_PATH.unlink()
        t0 = time.perf_counter()
        custody.seal_stage(str(TEMP_LEDGER_PATH), idx, name, payload)
        t1 = time.perf_counter()
        full_times.append((t1 - t0) * 1000)
    if TEMP_LEDGER_PATH.exists():
        TEMP_LEDGER_PATH.unlink()

    canon_hash_mean = statistics.mean(canon_times) + statistics.mean(hash_times)
    print(f"{name[:40]:40s} {n_bytes:10d} {canon_hash_mean:16.4f} {statistics.mean(sign_times):10.4f} "
          f"{statistics.mean(full_times):15.4f}")

print(f"\nFor comparison, Phase 2-6 original benchmark range (from PHASE7 benchmarking): "
      f"0.16-241.84ms canon+hash across stages of 60-121,840 records, ms/record "
      f"0.00104-0.00326 depending on payload schema (numeric-heavy vs string-heavy).")
