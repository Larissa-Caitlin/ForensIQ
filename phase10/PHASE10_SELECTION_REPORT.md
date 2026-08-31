# Phase 10 — Incident Selection Report

Scope: pick one TRAINING incident (the 5 held-out pass_ids — c03bae7d, 8bc379a5,
794cee0d, 4b50e67a, b3797aa3 — are excluded by construction) to illustrate the
reconstructed attack graph. All numbers below come from the real, final Phase 6
output (`mitre_mapping_results_final.jsonl`, 2,456 records) joined against
`ground_truth.jsonl` for pass_id attribution — no synthetic scoring.

## Method

All 19 training incidents that have at least one resolved (technique_id-assigned)
node were scored against the 5 criteria. Two mechanically require the exact same
logic Phase 8 already validated:

- **Ordering diversity**: "genuine cross-group `burst_unordered` pairs" means
  pairs of nodes both sourced `burst_unordered` but assigned to **different**
  `ordering_position` values (different burst clusters at different times) —
  same-position siblings have no defined relative order by construction, so a
  pair *within* one burst cluster isn't a real ordering test. Counted via
  distinct `ordering_position` values among `ordering_source='burst_unordered'`
  nodes.
- **794cee0d-style ambiguity exclusion**: reused the exact
  `AMBIGUOUS_EVENT_FAMILIES` set from `phase6/fallback_trigger.py`
  (`GetCallerIdentity`, `StartSession`, `CreateAccessKey`, `ResumeSession`,
  `ListCommandInvocations`, `SendCommand`, `GetCommandInvocation`) and the same
  density check Step 3a's composition check used on 794cee0d itself.

## Top 3 shortlist

| rank | pass_id | resolved nodes | techniques (/5) | genuine cross-position burst pairs | delivery_order_tiebreak | technique_documented_precedence | det / rag mix | ambiguity exposure | total graph size (nodes/edges) |
|---|---|---|---|---|---|---|---|---|---|
| 1 | **3abf44d8** | 63 | 4 (T1078.004, T1552.005, T1580, T1485) | **908** (4 distinct burst positions) | 3 | 1 (fires) | 59 det / 4 rag | 2 `GetCallerIdentity` hits / 63 (3.2%), **no T1136.003 present** | 71 nodes / 126 edges |
| 2 | bd55e423 | 60 | 4 (same set) | 747 (3 distinct burst positions) | 4 | 1 (fires) | 57 det / 3 rag | 2/60 (3.3%), no T1136.003 | ~68 / ~120 (not built) |
| 3 | 900a3c88 | 62 | 4 (same set) | 844 (4 distinct burst positions) | 5 | 0 (doesn't fire) | 58 det / 4 rag | 2/62 (3.2%), no T1136.003 | ~79 / ~185 (not built) |

Fourth-place note: `3ffce392` is close behind (57 resolved, 3 techniques —
missing T1552.005 — 836 cross-position burst pairs, TDP fires) but was
deprioritized on criterion 1 (technique diversity) alone.

Every other training incident tops out at 3 techniques and either 0 or 2
`burst_unordered`-sourced nodes confined to a single `ordering_position` (i.e.
structurally **no** genuine cross-position pair is possible), so they were not
competitive on criterion 2 regardless of their other scores.

**794cee0d-style ambiguity — checked, not assumed**: none of the top 4
candidates contain a single `T1136.003` node (confirmed against the full
19-incident table: `T1136.003` never appears in ANY training incident's
resolved set — it exists almost entirely in the held-out slice). 794cee0d's
label ambiguity was specifically a T1552.005-vs-T1136.003 confusion driven by
`SendCommand`/`GetCommandInvocation`/`CreateAccessKey` co-occurrence; with
T1136.003 structurally absent, that specific confusion cannot arise here. The
only `AMBIGUOUS_EVENT_FAMILIES` hits in the top 4 are `GetCallerIdentity`
(part of T1078.004's normal deterministic pattern, ~3% of nodes) — not the
SSM/IAM-persistence pattern being excluded.

## Selected: `3abf44d8-3ad8-4293-a645-ca8674dd3c70`

Chosen over bd55e423 and 900a3c88 (both essentially tied) because it's the only
one of the three that scores well on **every** mechanism simultaneously: highest
genuine cross-position `burst_unordered` pair count (908) of the three,
`technique_documented_precedence` actually fires (a rare mechanism worth
showing even though not required), `delivery_order_tiebreak` present (3 cases),
and a real deterministic/RAG resolution-path mix (59/4) — all at a size (71
graph nodes, 126 edges after deduping literal duplicate rows in `edges.jsonl`)
consistent with its peers and well within "readable force-directed graph"
territory, not the 500+ node full incident windows used elsewhere in Phase 8.

Proceeding to build the visualization from this incident's real data.
