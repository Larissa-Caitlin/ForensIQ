"""
ForensIQ Phase 8 - Node identification (technique classification) metrics.

Scope: this module scores ONLY the node-identification axis (does the
system assert the right MITRE technique for the right event) -- this is
the one axis Alharthi (2024) has any counterpart for (a binary TP/FP log
classifier). It says nothing about ordering/reconstruction, which is a
separate module (ordering_agreement_metrics.py) with no baseline
counterpart at all.

NO THRESHOLD/GATE LOGIC ANYWHERE IN THIS FILE. Every function returns
measured values only. The retired ">90% precision" figure has no source
anywhere in this codebase or in Alharthi (2024) -- see PHASE8_METRICS_
STATUS.md for the full search record -- and is never referenced, compared
against, or used to pass/fail anything here.

GROUND TRUTH: "ground_truth.jsonl" alone (pass_id, is_synthetic_pass_event)
does not carry a per-event MITRE technique label -- that requires the same
oracle join every Phase 6 script already uses: ground_truth.jsonl's
pass_id joined against campaign-manifest.jsonl's technique_start/
technique_end windows, mapped through the deterministic table's own
stratus_technique_id -> MITRE technique_id table. This module reuses that
join, GroundTruthGuard-protected, oracle-only -- ground truth is never fed
into any prediction, only used here for scoring after the fact.

CONFUSION DEFINITION (as specified, implemented exactly, not adjusted):
  TP = a genuine ground-truth-positive event, predicted, resolution_path
       != "unresolved", AND predicted technique == true technique.
  FN = a genuine ground-truth-positive event that was either never
       predicted at all (not in the prediction set -- e.g. the HGNN never
       flagged it) OR predicted but resolution_path == "unresolved".
  FP = EITHER (a) a predicted, non-unresolved technique assertion on a
       node that is not a genuine ground-truth-positive event at all, OR
       (b) a genuine ground-truth-positive event that got a non-unresolved
       but WRONG technique predicted (technique mismatch).

  NOTE on (b): a technique-mismatch on a genuine positive event counts
  ONLY toward FP here, not also toward FN -- this is the literal reading
  of the specified formula ("FN = ... not predicted, OR ... unresolved";
  mismatch is not listed as an FN trigger, only as an FP trigger). This
  means recall's denominator does not double-penalize a wrong-technique
  guess the way some per-class confusion-matrix conventions would.
  Disclosed explicitly here and in PHASE8_METRICS_STATUS.md so this
  doesn't read as an accidental omission.

  Ground-truth-NEGATIVE nodes (background/noise, no true technique) that
  were never flagged, or were flagged but resolved to "unresolved", are
  true negatives -- correctly excluded from precision/recall/F1 entirely,
  standard convention.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from mitre_lookup_table import LOOKUP_TABLE

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))

# Identical to rag_coverage_validation.py's identity-signature table --
# reused, not re-derived. No-op (always matches) for any technique not
# listed, per that module's own documented rationale (no analogous
# confound exists for T1078.004/T1136.003/T1485).
IDENTITY_SIGNATURE_BY_TECHNIQUE = {
    "T1580": "stratus-red-team-ec2-enumerate-role",
    "T1552.005": "stratus-red-team-ec2-steal-credentials-role",
}


def identity_matches_technique(event: dict, technique_id: str) -> bool:
    required_role = IDENTITY_SIGNATURE_BY_TECHNIQUE.get(technique_id)
    if required_role is None:
        return True
    identity = event.get("userIdentity") or {}
    if identity.get("type") != "AssumedRole":
        return False
    role_name = (identity.get("sessionContext") or {}).get("sessionIssuer", {}).get("userName", "")
    return role_name == required_role


def _stratus_to_mitre() -> dict:
    out = {}
    for candidates in LOOKUP_TABLE.values():
        for m in candidates:
            out.setdefault(m.stratus_technique_id, m.technique_id)
    return out


def build_ground_truth_technique_labels(pass_ids: set, held_out_pass_ids: set) -> tuple[dict, dict]:
    """
    Returns (true_label_by_node, event_time_by_node) for every event whose
    event_time falls inside one of the given pass_ids' documented
    technique windows. GroundTruthGuard-protected, oracle-only.

    Raises if any pass_id in `pass_ids` is also in held_out_pass_ids --
    defense in depth, this module must never be pointed at held-out
    incidents even by caller error, matching every other Phase 5/6 script.
    """
    if pass_ids & held_out_pass_ids:
        raise RuntimeError(
            f"build_ground_truth_technique_labels() called with held-out pass_id(s) "
            f"in scope: {pass_ids & held_out_pass_ids}. This module is training-"
            f"incidents-only until the explicit Phase 8 held-out run."
        )

    stratus_to_mitre = _stratus_to_mitre()

    event_time = {}
    with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            event_time[r["node_id"]] = r["event_time_utc"]

    pass_id_by_event = {}
    windows_raw = defaultdict(dict)
    with GroundTruthGuard(allow=["ground_truth.jsonl", "campaign-manifest.jsonl"]):
        with open(PHASE2_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                if r["pass_id"] in pass_ids:
                    pass_id_by_event[r["event_id"]] = r["pass_id"]
        with open(PHASE1_DIR / "campaign-manifest.jsonl", encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                pid = r.get("pass_id")
                if pid not in pass_ids:
                    continue
                ev = r.get("event")
                if ev == "technique_start":
                    windows_raw[(pid, r["technique"])]["start"] = r["utc"]
                elif ev == "technique_end":
                    windows_raw[(pid, r["technique"])]["end"] = r["utc"]

    from datetime import datetime
    def parse_ts(ts):
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")

    technique_windows = defaultdict(list)
    for (pid, tech), w in windows_raw.items():
        if "start" in w and "end" in w:
            technique_windows[pid].append((tech, parse_ts(w["start"]), parse_ts(w["end"])))

    true_label = {}
    for event_id, pid in pass_id_by_event.items():
        if event_id not in event_time:
            continue
        ev_time = parse_ts(event_time[event_id])
        matches = [tech for tech, start, end in technique_windows.get(pid, []) if start <= ev_time <= end]
        if matches:
            true_label[event_id] = stratus_to_mitre[matches[0]]

    return true_label, event_time


def _raw_event_by_node(node_ids: set) -> dict:
    event_meta = {}
    with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["node_id"] in node_ids:
                event_meta[r["node_id"]] = r

    REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")
    refs_by_file = defaultdict(list)
    for node_id, meta in event_meta.items():
        m = REF_PATTERN.match(meta["raw_event_ref"])
        refs_by_file[m.group("file")].append((node_id, int(m.group("idx"))))

    raw_event_by_node = {}
    for fname, entries in refs_by_file.items():
        with gzip.open(PHASE1_DIR / "ct-logs-final" / fname, "rt", encoding="utf-8") as f:
            records = json.load(f)["Records"]
        for node_id, rec_idx in entries:
            ev = records[rec_idx]
            assert ev["eventID"] == node_id
            raw_event_by_node[node_id] = ev
    return raw_event_by_node


def _confusion(universe_node_ids, true_label_by_node, predicted_by_node):
    tp = fp = fn = 0
    detail = {"tp": [], "fp_wrong_technique": [], "fp_on_negative": [], "fn_not_predicted": [], "fn_unresolved": []}
    for node_id in universe_node_ids:
        true_tech = true_label_by_node.get(node_id)
        pred = predicted_by_node.get(node_id)
        pred_tech = pred["predicted_technique"] if pred else None
        resolution_path = pred["resolution_path"] if pred else "not_flagged"
        asserted = pred_tech is not None and resolution_path != "unresolved"

        if true_tech is not None:
            if asserted and pred_tech == true_tech:
                tp += 1
                detail["tp"].append(node_id)
            elif not asserted:
                fn += 1
                if pred is None:
                    detail["fn_not_predicted"].append(node_id)
                else:
                    detail["fn_unresolved"].append(node_id)
            else:  # asserted, but wrong technique
                fp += 1
                detail["fp_wrong_technique"].append(node_id)
        else:
            if asserted:
                fp += 1
                detail["fp_on_negative"].append(node_id)
            # else: true negative, not scored

    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)) if (precision and recall and (precision + recall) > 0) else None
    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "n_universe": len(universe_node_ids),
        "n_ground_truth_positive": sum(1 for n in universe_node_ids if true_label_by_node.get(n) is not None),
        "detail_counts": {k: len(v) for k, v in detail.items()},
    }


def compute_node_identification_metrics(
    universe_node_ids: set,
    true_label_by_node: dict,
    predictions: list,
) -> dict:
    """
    universe_node_ids: ALL node_ids in evaluation scope (e.g. every event
      within the chosen incidents' time windows) -- required for FN to be
      counted correctly, including events never flagged/predicted at all.
    true_label_by_node: node_id -> MITRE technique_id, ground-truth-positive
      events only (from build_ground_truth_technique_labels()).
    predictions: list of dicts with the mitre_mapping_results_final.jsonl
      schema subset: node_id (== event_id), predicted_technique (==
      technique_id), technique_confidence, node_classification_confidence,
      resolution_path.

    FAILS LOUDLY (raises) if the prediction set's node_id scheme doesn't
    overlap the universe at all -- rather than silently scoring everything
    as "not predicted."
    """
    predicted_by_node = {p["node_id"]: p for p in predictions}

    if predictions and not (set(predicted_by_node) & universe_node_ids):
        raise ValueError(
            "node_id scheme mismatch: NONE of the predicted node_ids appear in "
            "universe_node_ids. Refusing to silently score this as all-FN -- "
            f"sample predicted ids: {list(predicted_by_node)[:3]}  "
            f"sample universe ids: {list(universe_node_ids)[:3]}"
        )
    unmatched_predictions = set(predicted_by_node) - universe_node_ids
    if unmatched_predictions:
        raise ValueError(
            f"{len(unmatched_predictions)} predicted node_id(s) are not in "
            f"universe_node_ids at all -- refusing to silently drop them. "
            f"Sample: {sorted(unmatched_predictions)[:5]}"
        )

    raw_result = _confusion(universe_node_ids, true_label_by_node, predicted_by_node)

    # Identity-filtered variant: restrict the GROUND-TRUTH-POSITIVE
    # population to events whose real CloudTrail identity matches their
    # true technique's documented assumed-role signature -- per the Phase
    # 6 finding that the naive technique-window join over-attributes
    # incidental background traffic. Negative (background) nodes used for
    # FP are NOT identity-filtered in either variant -- the filter's job
    # is to correct which ground-truth POSITIVES are trustworthy, not to
    # change what counts as a false assertion on background traffic.
    raw_event_by_node = _raw_event_by_node(set(true_label_by_node) | set(predicted_by_node))
    identity_filtered_universe = set(universe_node_ids)
    identity_filtered_true_label = {}
    for node_id, tech in true_label_by_node.items():
        if node_id in raw_event_by_node and identity_matches_technique(raw_event_by_node[node_id], tech):
            identity_filtered_true_label[node_id] = tech
        # nodes whose identity does NOT match are excluded from the
        # identity-filtered true-label set (so they stop being scoreable
        # as ground-truth-positive at all in this variant) but remain in
        # the universe as unlabeled (background-for-this-purpose) nodes.

    identity_result = _confusion(identity_filtered_universe, identity_filtered_true_label, predicted_by_node)

    n_excluded_by_identity_filter = len(true_label_by_node) - len(identity_filtered_true_label)

    return {
        "raw": raw_result,
        "identity_filtered": identity_result,
        "n_ground_truth_positive_excluded_by_identity_filter": n_excluded_by_identity_filter,
        "baseline_comparability": (
            "Node-identification (this metric) is the ONLY axis Alharthi (2024) has any "
            "counterpart for (binary TP/FP log classifier, no precision/recall/F1 formula "
            "defined there, evaluated only qualitatively). No threshold applied here -- "
            "measured values only."
        ),
    }
