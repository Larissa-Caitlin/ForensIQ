# Phase 10b — Multi-Incident Selection

Combined score = technique_count (max 4 — `T1136.003` never appears in any
training incident, so 4/5 is the real ceiling) + ordering-mechanism diversity
(distinct `ordering_source` values present, max 4: `timestamp`,
`burst_unordered`, `delivery_order_tiebreak`, `technique_documented_precedence`)
+ resolution-path mix (1 if both `deterministic` and `rag_fallback` appear —
true for all 19 training incidents with resolved nodes, so this term doesn't
differentiate but is reported for completeness). Same source data as Phase 10a
(`mitre_mapping_results_final.jsonl` joined to `ground_truth.jsonl`).

| rank | short_id | tech | mech | mix | score | api nodes | max burst cluster |
|---|---|---|---|---|---|---|---|
| 1 | 3abf44d8 | 4 | 4 | 1 | **9** | 63 | 19 |
| 2 | bd55e423 | 4 | 4 | 1 | **9** | 60 | 23 |
| 3 | 3ffce392 | 3 | 4 | 1 | **8** | 57 | 22 |
| 3 | 900a3c88 | 4 | 3 | 1 | **8** | 62 | 22 |
| 5 | 02d11a1e | 3 | 3 | 1 | **7** | 12 | 2 |
| 5 | 534e3724 | 3 | 3 | 1 | **7** | 12 | 2 |
| 7 | 883597a6 | 3 | 2 | 1 | **6** | 11 | 0 |

Rank 7 tiebreak (5-way tie at score 6) went to node count: 883597a6 (11) beat
2b3dd469 (10), 2bad9ac8 (9), 22d60a84/80850b51 (8 each).

**Selected 7** (within the requested 6-8 range): `3abf44d8`, `bd55e423`,
`3ffce392`, `900a3c88`, `02d11a1e`, `534e3724`, `883597a6`. This set spans the
full range that actually exists in the training data — from the two
full-4-mechanism/4-technique incidents down to 883597a6, which has zero
`burst_unordered` nodes at all (a genuine negative case, useful for showing
the hybrid-layout fix doesn't fire when there's nothing to collapse).

Four of the seven (3abf44d8, bd55e423, 3ffce392, 900a3c88) have a burst
cluster **above the 12-node hybrid-layout threshold** (19–23 nodes) — this is
exactly the case Part 1's fix targets. The other three (02d11a1e, 534e3724,
883597a6) top out at 0–2 nodes per burst, so they never trigger collapse and
render with the plain force layout, confirming the threshold degrades cleanly.

Extraction: `extract_multi_incident_data.py` → `app/data/{short_id}.json` (7
files, same schema as Phase 10a) + `app/data/manifest.json` (list-page badge
summary, avoids fetching all 7 full files just to render cards).
