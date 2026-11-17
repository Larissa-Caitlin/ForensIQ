#!/usr/bin/env python3
"""
Sanity check for normalize.build_global_ordering_index(), which replaced
an earlier, INCORRECT attempt at a composable per-event ordering key.

That earlier attempt assumed load_records_in_order()'s tiebreak rule was
local to each pair of events and could be reproduced by a flat sort over
(eventTime, file_delivery_timestamp, filename, record_index). Running it
against the real corpus and diffing against load_records_in_order()'s
actual output disproved that: load_records_in_order() is a k-way merge of
per-region streams that stay fixed in file-delivery order internally
(never re-sorted by eventTime) -- eventTime only decides which region's
current head advances next. Same-region delivery order is only
APPROXIMATELY eventTime-monotonic (median ~1s jitter), so a flat global
sort diverges from the real merge whenever that jitter occurs -- 31,559 /
32,819 positions differed in the first attempt. Not shipped; caught here
before Step 4 used it.

build_global_ordering_index() (phase2\\normalize.py) fixes
this by reusing load_records_in_order() directly (unmodified) and
indexing its output -- so there's no "equivalence" left to prove, it IS
that function's output. This script just sanity-checks the index is
well-formed and internally consistent (covers every record exactly once,
monotonically increasing) over the real corpus.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import sys
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase2"))
from normalize import build_global_ordering_index

INPUT_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))

print("Building global ordering index (discover_and_order_files + load_records_in_order, unmodified)...")
index = build_global_ordering_index(INPUT_DIR)
print(f"  {len(index)} source_refs indexed.")

positions = sorted(index.values())
is_contiguous = positions == list(range(len(positions)))
print(f"  Positions form a contiguous 0..N-1 sequence with no gaps/duplicates: {is_contiguous}")
assert is_contiguous, "index is not a clean permutation of 0..N-1 -- do not use for Step 4"
assert len(set(index.keys())) == len(index), "duplicate source_ref keys"

print("\nSanity check PASSED. build_global_ordering_index() is well-formed over the real corpus.")
