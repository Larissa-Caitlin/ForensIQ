"""
ForensIQ Phase 8 - Ordering/reconstruction agreement metrics.

NO BASELINE COUNTERPART. Alharthi (2024) has no reconstruction or
ordering capability at all (confirmed by full-text read, see
PHASE8_METRICS_STATUS.md) -- it cannot be scored on this metric. Every
result dict returned by this module carries an explicit
"baseline_comparability" field saying so; never present a number from
this module next to a baseline figure as if they're comparable.

NO THRESHOLD/GATE LOGIC ANYWHERE IN THIS FILE. Measured values only.

GROUND-TRUTH ORDER: real event_time_utc per node, at CloudTrail's native
second granularity (no finer field exists on any raw record, confirmed
during Phase 6 Step 4). A pair of events is "ground-truth-orderable" only
if their true event_time_utc differs -- pairs sharing the same second have
no ground-truth signal to check agreement against and are excluded from
both metrics entirely (not scored as either right or wrong).

PER-ordering_source REPORTING: pairs are attributed to an ordering_source
bucket only when BOTH members of the pair share that same predicted
ordering_source -- a pair spanning two different mechanisms (e.g. one
member "timestamp", the other "burst_unordered") doesn't have a single
reliability profile to attribute to, so it's scored only in the "overall"
bucket, never double counted into a per-source bucket it doesn't
unambiguously belong to. This also means "burst_unordered" pairs are, by
construction, cross-burst comparisons only -- pairs of nodes WITHIN the
same burst share both position AND true event_time (that's the definition
of a burst), so they're excluded from ground-truth-orderable pairs
automatically, not specially handled here.

METRICS:
  - Pairwise order agreement: (# ground-truth-orderable pairs where
    predicted relative order matches true relative order) / (# such
    pairs). A pair where the two predicted ordering_positions are EQUAL
    (a tied prediction) cannot match a strict true order and counts as
    non-matching -- tracked separately as "tied_predictions" in the
    output, not silently folded into a generic "wrong" bucket.
  - Kendall's tau-b: standard rank-correlation, computed only over the
    ground-truth-orderable pair population (so there are no ties in the
    true-time ranking by construction -- T=0). Formula used:
        tau_b = (P - Q) / sqrt((P + Q) * (P + Q + U))
    where P=concordant, Q=discordant, U=pairs tied in predicted position
    only. Implemented directly (O(n^2) pairwise comparison, fine at the
    incident/small-sample scale this module is used at) -- no scipy
    dependency available in this environment.
"""
from collections import defaultdict
from datetime import datetime
from itertools import combinations


def _parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


def _pairwise_scores(pairs):
    """pairs: list of (true_time_a, true_time_b, pred_pos_a, pred_pos_b),
    already restricted to true_time_a != true_time_b (ground-truth-
    orderable). Returns concordant, discordant, tied_pred counts."""
    concordant = discordant = tied_pred = 0
    for t_a, t_b, p_a, p_b in pairs:
        true_order_ab = t_a < t_b
        if p_a == p_b:
            tied_pred += 1
            continue
        pred_order_ab = p_a < p_b
        if pred_order_ab == true_order_ab:
            concordant += 1
        else:
            discordant += 1
    return concordant, discordant, tied_pred


def _summarize(concordant, discordant, tied_pred):
    total = concordant + discordant + tied_pred
    if total == 0:
        return {"n_ground_truth_orderable_pairs": 0, "concordant": 0, "discordant": 0,
                "tied_predictions": 0, "pairwise_agreement": None, "kendall_tau_b": None}
    agreement = concordant / total
    denom = (concordant + discordant) * (concordant + discordant + tied_pred)
    tau_b = ((concordant - discordant) / (denom ** 0.5)) if denom > 0 else None
    return {
        "n_ground_truth_orderable_pairs": total,
        "concordant": concordant, "discordant": discordant, "tied_predictions": tied_pred,
        "pairwise_agreement": agreement, "kendall_tau_b": tau_b,
    }


def compute_ordering_agreement_metrics(predicted_nodes: list, event_time_by_node: dict) -> dict:
    """
    predicted_nodes: list of dicts, one per node THAT WAS ORDERED (i.e.
      ordering_position is not None) within ONE incident: {node_id,
      ordering_position, ordering_source}. Caller is responsible for
      scoping this to a single incident and to training incidents only
      (this module does not itself apply the held-out boundary -- it has
      no ground-truth-guard access of its own; see the validation runner
      for where that's enforced).
    event_time_by_node: node_id -> event_time_utc string, for every node
      in predicted_nodes (real ground-truth order signal).

    Returns overall metrics plus a per-ordering_source breakdown.
    """
    missing_times = [n["node_id"] for n in predicted_nodes if n["node_id"] not in event_time_by_node]
    if missing_times:
        raise ValueError(f"{len(missing_times)} predicted node(s) have no event_time_by_node entry -- "
                          f"cannot score ordering agreement without ground-truth time. "
                          f"Sample: {missing_times[:5]}")

    nodes = [(n["node_id"], _parse_ts(event_time_by_node[n["node_id"]]), n["ordering_position"], n["ordering_source"])
             for n in predicted_nodes]

    all_pairs = []
    per_source_pairs = defaultdict(list)
    for (id_a, t_a, p_a, src_a), (id_b, t_b, p_b, src_b) in combinations(nodes, 2):
        if t_a == t_b:
            continue  # not ground-truth-orderable
        pair = (t_a, t_b, p_a, p_b)
        all_pairs.append(pair)
        if src_a == src_b:
            per_source_pairs[src_a].append(pair)

    overall = _summarize(*_pairwise_scores(all_pairs))

    per_source = {}
    for source in ("timestamp", "burst_unordered", "delivery_order_tiebreak", "technique_documented_precedence"):
        pairs = per_source_pairs.get(source, [])
        per_source[source] = _summarize(*_pairwise_scores(pairs))

    unrecognized_sources = set(per_source_pairs) - {"timestamp", "burst_unordered",
                                                      "delivery_order_tiebreak", "technique_documented_precedence"}
    if unrecognized_sources:
        raise ValueError(f"Unrecognized ordering_source value(s) encountered: {unrecognized_sources}")

    return {
        "overall": overall,
        "per_ordering_source": per_source,
        "n_nodes_scored": len(nodes),
        "baseline_comparability": (
            "NO BASELINE COUNTERPART. Alharthi (2024) has no reconstruction/ordering "
            "capability -- this metric cannot be scored for that baseline and must never "
            "be presented next to a baseline figure as if comparable."
        ),
    }
