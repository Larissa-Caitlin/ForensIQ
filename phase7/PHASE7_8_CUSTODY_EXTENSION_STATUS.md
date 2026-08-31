# Phase 7/8 Custody Chain Extension Status

**Scope**: extend the existing 7-entry Phase 2-6 custody chain to cover Phase 8's real
outputs. The original 7 entries were not modified or re-sealed.

## 1. Pre-check: existing chain state

Ran `verify.py` against the existing `custody_ledger.jsonl` **before touching anything**:

```
Entries checked: 7
Chain integrity: VALID (all hashes chain correctly, all signatures verify)
ok=True  entries_checked=7
```

Confirmed clean — proceeded to extend.

## 2. Real data artifacts identified per step (not prose summaries)

Every `PHASE8_*.md` status doc was traced back to its actual underlying result files.
Two steps (Step 1 metrics, Step 3a composition check) produced no structured JSON —
only `.log` files containing the real captured output of the computation. These are
still genuine data (the literal printed results), not prose written about them, and are
sealed as such. All other steps' real JSON/JSONL result files were identified and
sealed directly.

## 3. Seal granularity: 6 seals, one per major Phase 8 step — justified, not defaulted

Checked actual file timestamps before deciding, rather than assuming a split:

| step | real time window |
|---|---|
| Step 1 (metrics implementation + validation) | Aug 14 21:41–22:10 |
| Step 2a (rule-based baseline) | Aug 15 10:24–11:02 |
| Step 2b (Alharthi baseline, training-sample) | Aug 15 11:17–11:44 |
| Step 2c (Adediran baseline, training + 100-event) | Aug 15 11:54–15:55 |
| Step 3a (held-out composition check) | Aug 15 16:03 |
| Step 3b (held-out evaluation, headline result) | Aug 15 16:14–17:19 |

**Six genuinely non-overlapping, separately-provenanced work sessions** — including a
real API-cost gap within Step 2c (pilot batch vs. the later 100-event follow-up) and a
real bug-found-and-fixed cycle within Step 3b. This directly matches the reasoning
Phase 6 already used to justify its own 3-way split (deterministic/RAG/ordering ran at
genuinely different times with different provenance) — applied here at the same
granularity, not defaulted to "one seal for all of Phase 8" (which would collapse six
distinct real events into one) or "one seal per file" (which would fragment past where
the actual provenance boundaries sit).

**What's sealed**: for Step 3b specifically, both the two buggy intermediate runs' logs
and the final corrected run are included in the sealed payload — not just the clean
final answer — preserving the real audit trail of the two bugs found and fixed during
that step, consistent with this project's standing practice of never hiding a caught
mistake.

## 4. New chain entries (stage_index 7–12, extending the existing chain)

| # | stage_name | chain_hash | signature |
|---|---|---|---|
| 7 | phase8_metrics_implementation_and_validation | `e41c08bd88187e61...` | `cXAoNGRlyJhuy/lI...` |
| 8 | phase8_rulebased_baseline | `3ea5310646a7c8c7...` | `gMGHNjb7m+zm4ppr...` |
| 9 | phase8_alharthi_baseline_training | `691336c473b1c18b...` | `YIR2pglncGdqcwju...` |
| 10 | phase8_adediran_baseline_training | `f02c39b6cec66c97...` | `OXGZoKhuyCk4897+...` |
| 11 | phase8_heldout_composition_check | `a9290467df176b74...` | `dHDLZzxHLtaSt6os...` |
| 12 | phase8_heldout_evaluation | `81d01e3b97b20232...` | `J0155L7T/33PW8fC...` |

All signed with the same regenerated key (`signer_key_id=c061007af007d0f9`) used
throughout Phase 7. Chain-hash-linked forward from entry 6, not a new/separate chain.

## 5. Full end-to-end verification

```
Entries checked: 13
Chain integrity: VALID (all hashes chain correctly, all signatures verify)
result.ok=True  entries_checked=13
```

Original 7 + new 6 = 13, verified clean end to end.

## 6. Timing/overhead

Same benchmark methodology as Phase 7's original `benchmark_sealing.py` (canonicalize/
hash/sign timed separately, 20 repeats against a throwaway temp ledger, never touching
the real one):

| stage | payload size | canon+hash (ms) | sign (ms) | full seal_stage (ms) |
|---|---|---|---|---|
| phase8_metrics_implementation_and_validation | 33 KB | 0.076 | 0.034 | 0.582 |
| phase8_rulebased_baseline | 1,659 KB | 10.227 | 0.029 | 11.248 |
| phase8_alharthi_baseline_training | 41 KB | 0.160 | 0.028 | 0.666 |
| phase8_adediran_baseline_training | 98 KB | 0.431 | 0.028 | 1.047 |
| phase8_heldout_composition_check | 7 KB | 0.023 | 0.028 | 0.528 |
| phase8_heldout_evaluation | 577 KB | 3.089 | 0.029 | 3.857 |

**Total overhead for all 6 new seals combined: ~17.9 ms** — negligible, consistent with
Phase 7's original finding that sealing overhead is a non-issue at any scale seen in
this project.

**Payload-schema finding, consistent with the already-documented Phase 2-6 result**:
cost scales with payload size, and Phase 8's payloads are uniformly on the string-heavy
end of the spectrum (JSON dumps of predictions/log text, no numeric tensor data at all,
unlike Phase 3's graph payload). Per-byte cost here (`phase8_rulebased_baseline`:
10.227ms / 1,659,129 bytes ≈ 6.17×10⁻⁶ ms/byte; `phase8_heldout_evaluation`: 3.089ms /
577,156 bytes ≈ 5.35×10⁻⁶ ms/byte) is consistent between the two largest Phase 8
payloads, and in the same range as Phase 2's own string-heavy per-byte rate from the
original benchmark — **Phase 8 doesn't introduce a new payload-cost regime, it simply
sits uniformly at the string-heavy end already characterized in Phase 7's original
report**, rather than showing the numeric-tensor-heavy cheap rate Phase 3's graph
payload showed. `sign_chain_hash()` remains flat (~0.028-0.034ms) regardless of payload
size, as expected — Ed25519 signs a fixed 32-byte hash regardless of how much data
produced it.

## Confirmation: no threshold/gate logic

No pass/fail comparisons in `seal_phase8.py` or `benchmark_phase8_sealing.py` beyond
the explicit missing-file completeness check (refuses to seal an incomplete payload,
not a result-quality gate). All values reported are measured.

## Status

Phase 7/8 custody chain extension complete: pre-check confirmed clean before touching
anything, 6 seals applied with justified (not defaulted) granularity covering real data
artifacts (not prose), full 13-entry chain verified end to end, and timing/overhead
reported consistent with Phase 7's original findings. Stopping here for review before
this is considered closed.
