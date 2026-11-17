#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 2c - Adediran et al. 2026 baseline reimplementation.

Two-stage pipeline, evaluated on RAW INDIVIDUAL CLOUDTRAIL EVENTS -- no
graph, no RL triage, no session context, matching her method's actual
scope exactly (she classifies single independent events; graph-based
attack-chain reconstruction and temporal event sequences are explicitly
named as future work in her paper, not something her method has today).

Stage 1: Claude generates a natural-language search query from the raw
  event's fields (query generation).
Stage 2: lexical retrieval (adediran_knowledge_base.retrieve_top_k) picks
  the top-3 most relevant technique chunks using that query; Claude is
  then RAG-grounded-prompted with ONLY those chunks (not all 5) plus a
  no_match option, to produce the final classification.

MODEL SUBSTITUTION (locked decision #1): Claude via $CLAUDE_CODE_EXECPATH,
NOT Gemini 2.5 Pro. Her reported 78/85/78/79% accuracy/precision/recall/F1
figures are Gemini-specific and are NOT a target this reimplementation is
claimed to reproduce.

GOVERNANCE: a small cost-estimation batch runs FIRST. If the extrapolated
cost of running the full raw-event population exceeds $5, this script
STOPS and reports rather than spending further without confirmation (same
precedent as Phase 6's escalating-scale validation discipline).
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import re
import subprocess
import sys
import time
import bisect
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
from adediran_knowledge_base import retrieve_top_k
from node_identification_metrics import build_ground_truth_technique_labels, compute_node_identification_metrics

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from rag_fallback import (
    TECHNIQUE_CORPUS, NO_MATCH_OPTION_WORDING, RAG_TECHNIQUE_IDS, RAG_NO_MATCH,
    EVENT_FIELDS_FOR_PROMPT, CLAUDE_CLI_PATH, RAG_MODEL, _assert_no_ground_truth_leakage,
)

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from reward import RewardComputer

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import compute_held_out_node_ids

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))

SAMPLE_PASS_IDS = {
    "37d40043-3c26-4211-af02-5b5ea8884e1d", "02d11a1e-5f86-40fa-ace9-350218b1ed67",
    "883597a6-3d3f-4da1-94a2-cc04cf8cd40d", "900a3c88-6f11-43be-b948-9d19d1fc9a0d",
    "3abf44d8-3ad8-4293-a645-ca8674dd3c70", "3ffce392-95ce-4559-a786-5d35e2b3c605",
    "bd55e423-0cc9-4d23-a223-7684a3d2163c",
}

PER_CALL_MAX_BUDGET_USD = 0.20
CALL_TIMEOUT_SECONDS = 60
MAX_RETRIES = 3
TOP_K = 3
COST_CEILING_USD = 5.00

# ==========================================================================
# Stage 1 prompt/schema: query generation.
# ==========================================================================
STAGE1_SYSTEM_PROMPT = (
    "You are analyzing a single AWS CloudTrail event to prepare it for retrieval "
    "against a knowledge base of documented attack techniques. Generate a concise "
    "natural-language search query describing the security-relevant activity this "
    "event could represent -- the kind of query a security analyst would type into "
    "a search tool to find matching threat documentation. Base this ONLY on the "
    "event fields given; do not assume this event is malicious."
)
STAGE1_USER_TEMPLATE = """Event fields (raw CloudTrail):

{event_block}

Generate a short natural-language search query (one sentence) describing the
activity this event represents, suitable for retrieving relevant attack-technique
documentation."""

STAGE1_SCHEMA = {
    "type": "object",
    "properties": {"query": {"type": "string", "description": "Natural-language search query."}},
    "required": ["query"],
    "additionalProperties": False,
}

# ==========================================================================
# Stage 2 prompt/schema: RAG-grounded classification over top-k chunks only.
#
# CACHING NOTE (Step 2c follow-up): the retrieved technique_block content
# lives in the SYSTEM prompt, keyed only by WHICH top-k combination was
# retrieved -- not per-event. Confirmed empirically in Phase 6 that the
# Claude CLI's underlying API call benefits from Anthropic's own server-
# side prompt cache whenever consecutive calls share an identical prompt
# prefix (cache_creation_input_tokens high on a cold call, cache_read_
# input_tokens high and cheap on a warm one), even across separate
# subprocess invocations within the same batch run. With only 5 techniques
# and top_k=3, there are only C(5,3)=10 possible retrieved combinations --
# so any two events that retrieve the SAME combination now share a
# byte-identical system prompt and can hit the cache, even though they're
# different events. Only the truly per-event content (the query string,
# the raw event JSON) stays in the user prompt, which is never cacheable
# across events regardless of structure. This is the real lever checked
# and implemented per this follow-up's task 1 -- not assumed, verified
# with a small before/after test (see status doc).
# ==========================================================================
STAGE2_SYSTEM_PROMPT_TEMPLATE = (
    "You are classifying a single AWS CloudTrail event against a SUBSET of "
    "candidate attack techniques, retrieved as the most relevant matches for a "
    "prior search query. You will be given the event's raw fields and the search "
    "query generated for it in the user message. Decide whether this event is "
    "consistent with exactly one of the retrieved techniques below, or with none "
    "of them.\n\n"
    "Rules:\n"
    "- Base your judgment ONLY on the event fields and technique descriptions "
    "provided.\n"
    "- Choose \"no_match\" whenever the evidence is ambiguous, insufficient, or "
    "consistent with ordinary background AWS activity.\n"
    "- Your confidence value must reflect your actual uncertainty.\n"
    "- Respond ONLY in the required structured format.\n\n"
    "Retrieved candidate techniques (top {k} most relevant to the query):\n\n"
    "{technique_block}\n\n"
    "{no_match_option_number}. no_match\n"
    "{no_match_wording}"
)
STAGE2_USER_TEMPLATE = """Search query generated for this event: "{query}"

Here is the event to classify (raw CloudTrail fields only):

{event_block}

Classify this event as exactly one of the retrieved technique_ids listed in the
system prompt, or no_match. Provide your classification, a confidence value from
0.0 to 1.0, and a brief one-sentence rationale."""

STAGE2_SCHEMA_BASE = {
    "type": "object",
    "properties": {
        "classification": {"type": "string", "description": "One of the retrieved technique_ids, or 'no_match'."},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "rationale": {"type": "string"},
    },
    "required": ["classification", "confidence", "rationale"],
    "additionalProperties": False,
}


def _call_claude_cli(system_prompt: str, user_prompt: str, schema: dict) -> dict:
    cmd = [
        CLAUDE_CLI_PATH, "--print", "--output-format", "json",
        "--model", RAG_MODEL,
        "--system-prompt", system_prompt,
        "--json-schema", json.dumps(schema),
        "--max-budget-usd", str(PER_CALL_MAX_BUDGET_USD),
        user_prompt,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                               timeout=CALL_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(f"claude CLI timed out after {CALL_TIMEOUT_SECONDS}s") from e
    if proc.returncode != 0:
        raise RuntimeError(f"claude CLI exited {proc.returncode}: stderr={proc.stderr[:500]!r}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"claude CLI stdout not valid JSON: {e}; stdout={proc.stdout[:500]!r}") from e


def _event_block(event: dict) -> str:
    subset = {k: event[k] for k in EVENT_FIELDS_FOR_PROMPT if k in event}
    return json.dumps(subset, indent=2, default=str)


def stage1_generate_query(event: dict) -> tuple:
    """Returns (query, cost_usd). Raises after MAX_RETRIES."""
    _assert_no_ground_truth_leakage(event)
    last_error = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            response = _call_claude_cli(STAGE1_SYSTEM_PROMPT,
                                         STAGE1_USER_TEMPLATE.format(event_block=_event_block(event)),
                                         STAGE1_SCHEMA)
            if response.get("is_error"):
                raise RuntimeError(f"API error: {response.get('result')}")
            structured = response.get("structured_output")
            query = structured.get("query") if structured else None
            if not query:
                raise RuntimeError(f"no query in response: {response.get('result')!r}")
            return query, response.get("total_cost_usd", 0.0)
        except Exception as e:
            last_error = e
            if attempt < MAX_RETRIES:
                time.sleep(2 ** (attempt - 1))
    raise RuntimeError(f"stage 1 failed after {MAX_RETRIES} attempts: {last_error}")


def stage2_classify(event: dict, query: str, retrieved_ids: list) -> dict:
    """Returns dict with classification/confidence/rationale/cost_usd/
    cache_creation_tokens/cache_read_tokens. Raises after MAX_RETRIES."""
    _assert_no_ground_truth_leakage(event)

    def _render_sources(sources):
        return "\n".join(f"   Source ({s['claim']}): {s['url']}" for s in sources)

    technique_block = "\n\n".join(
        f"{i+1}. {tid} -- {TECHNIQUE_CORPUS[tid]['name']} ({TECHNIQUE_CORPUS[tid]['tactic']})\n"
        f"   {TECHNIQUE_CORPUS[tid]['description']}\n"
        f"{_render_sources(TECHNIQUE_CORPUS[tid]['sources'])}"
        for i, tid in enumerate(retrieved_ids)
    )
    # Corpus (retrieved_ids-dependent, but NOT per-event) lives in the
    # system prompt -- see CACHING NOTE above STAGE2_SYSTEM_PROMPT_TEMPLATE.
    system_prompt = STAGE2_SYSTEM_PROMPT_TEMPLATE.format(
        k=len(retrieved_ids), technique_block=technique_block,
        no_match_option_number=len(retrieved_ids) + 1, no_match_wording=NO_MATCH_OPTION_WORDING,
    )
    user_prompt = STAGE2_USER_TEMPLATE.format(query=query, event_block=_event_block(event))
    schema = dict(STAGE2_SCHEMA_BASE)
    schema["properties"] = dict(schema["properties"])
    schema["properties"]["classification"] = {
        "type": "string", "enum": [*retrieved_ids, RAG_NO_MATCH],
        "description": "One of the retrieved technique_ids, or 'no_match'.",
    }

    last_error = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            response = _call_claude_cli(system_prompt, user_prompt, schema)
            if response.get("is_error"):
                raise RuntimeError(f"API error: {response.get('result')}")
            structured = response.get("structured_output")
            if not structured:
                raise RuntimeError(f"no structured_output: {response.get('result')!r}")
            classification = structured.get("classification")
            confidence = structured.get("confidence")
            if classification not in (*retrieved_ids, RAG_NO_MATCH):
                raise RuntimeError(f"classification {classification!r} not in retrieved set")
            if not isinstance(confidence, (int, float)) or not (0.0 <= confidence <= 1.0):
                raise RuntimeError(f"confidence {confidence!r} not a float in [0,1]")
            usage = response.get("usage", {})
            return {
                "classification": classification, "confidence": float(confidence),
                "rationale": structured.get("rationale"), "cost_usd": response.get("total_cost_usd", 0.0),
                "cache_creation_tokens": usage.get("cache_creation_input_tokens"),
                "cache_read_tokens": usage.get("cache_read_input_tokens"),
            }
        except Exception as e:
            last_error = e
            if attempt < MAX_RETRIES:
                time.sleep(2 ** (attempt - 1))
    raise RuntimeError(f"stage 2 failed after {MAX_RETRIES} attempts: {last_error}")


def classify_event(event: dict) -> dict:
    """Full two-stage pipeline for one raw event. Returns a dict with
    technique_id (None if no_match/failed), technique_confidence,
    resolution_path, cost_usd, error."""
    total_cost = 0.0
    try:
        query, c1 = stage1_generate_query(event)
        total_cost += c1
        retrieved_ids = retrieve_top_k(query, k=TOP_K)
        result = stage2_classify(event, query, retrieved_ids)
        total_cost += result["cost_usd"]
        classification = result["classification"]
        technique_id = None if classification == RAG_NO_MATCH else classification
        return {
            "technique_id": technique_id, "technique_confidence": result["confidence"],
            "resolution_path": "adediran_classified" if technique_id else "adediran_no_match",
            "query": query, "retrieved_ids": retrieved_ids, "rationale": result["rationale"],
            "cost_usd": total_cost, "error": None,
            "cache_creation_tokens": result.get("cache_creation_tokens"),
            "cache_read_tokens": result.get("cache_read_tokens"),
        }
    except Exception as e:
        return {
            "technique_id": None, "technique_confidence": 0.0, "resolution_path": "unresolved",
            "query": None, "retrieved_ids": None, "rationale": None,
            "cost_usd": total_cost, "error": str(e),
        }


# ==========================================================================
# Setup: 7-incident universe (raw event level), same sample as other
# baselines.
# ==========================================================================
held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
rc = RewardComputer()
events_by_pass = rc.events_by_pass_id()
event_time = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        event_time[r["node_id"]] = r["event_time_utc"]
all_ids_sorted = sorted(event_time.keys(), key=lambda n: event_time[n])
all_times_sorted = [event_time[n] for n in all_ids_sorted]


def build_incident_window(pass_id):
    pos_events = events_by_pass.get(pass_id, [])
    times = [event_time[e] for e in pos_events]
    tmin, tmax = min(times), max(times)
    lo = bisect.bisect_left(all_times_sorted, tmin)
    hi = bisect.bisect_right(all_times_sorted, tmax)
    return all_ids_sorted[lo:hi]


universe = set()
for pid in SAMPLE_PASS_IDS:
    universe.update(build_incident_window(pid))
assert not (held_out_node_ids & universe)
print(f"Full raw-event population for the 7-incident sample: {len(universe)} events")
print(f"(This is the SAME as the graph-node universe elsewhere -- nodes_api_action.jsonl "
      f"is already a 1:1 event<->node mapping, confirmed in the earlier '1,176' investigation. "
      f"It DIFFERS from the FLAGGED-subset counts used to evaluate the HGNN (615) and "
      f"rule-based (804) baselines, since Adediran's method has no pre-filtering stage -- "
      f"every raw event is independently classified, matching Alharthi's full-universe scope.)")

true_label_by_node, _ = build_ground_truth_technique_labels(SAMPLE_PASS_IDS, held_out_pass_ids)
true_label_by_node = {n: t for n, t in true_label_by_node.items() if n in universe}

event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in universe:
            event_meta[r["node_id"]] = r
REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")
from collections import defaultdict
refs_by_file = defaultdict(list)
for node_id in universe:
    m = REF_PATTERN.match(event_meta[node_id]["raw_event_ref"])
    refs_by_file[m.group("file")].append((node_id, int(m.group("idx"))))
raw_event_by_node = {}
import gzip
for fname, entries in refs_by_file.items():
    with gzip.open(PHASE1_DIR / "ct-logs-final" / fname, "rt", encoding="utf-8") as f:
        records = json.load(f)["Records"]
    for node_id, rec_idx in entries:
        ev = records[rec_idx]
        assert ev["eventID"] == node_id
        raw_event_by_node[node_id] = ev

if __name__ == "__main__":
    import random
    random.seed(42)

    # ======================================================================
    # Small cost-estimation batch FIRST -- stratified: some ground-truth-
    # positive, some background, across multiple incidents.
    # ======================================================================
    TEST_BATCH_SIZE = 20
    positive_pool = [n for n in universe if n in true_label_by_node]
    negative_pool = [n for n in universe if n not in true_label_by_node]
    random.shuffle(positive_pool)
    random.shuffle(negative_pool)
    n_pos_sample = TEST_BATCH_SIZE // 2
    test_batch = positive_pool[:n_pos_sample] + negative_pool[:TEST_BATCH_SIZE - n_pos_sample]
    print(f"\nCost-estimation batch: {len(test_batch)} events "
          f"({sum(1 for n in test_batch if n in true_label_by_node)} ground-truth-positive, "
          f"{sum(1 for n in test_batch if n not in true_label_by_node)} background)")

    batch_results = {}
    batch_cost = 0.0
    for i, node_id in enumerate(test_batch):
        result = classify_event(raw_event_by_node[node_id])
        batch_results[node_id] = result
        batch_cost += result["cost_usd"]
        print(f"  [{i+1:2d}/{len(test_batch)}] node={node_id[:8]}  -> {result['technique_id']}  "
              f"(conf={result['technique_confidence']:.2f})  cost=${result['cost_usd']:.4f}"
              f"{'  ERROR: ' + result['error'] if result['error'] else ''}")

    n_calls_this_batch = len(test_batch) * 2  # 2 stages each, ignoring retries for this estimate
    cost_per_event = batch_cost / len(test_batch)
    projected_full_cost = cost_per_event * len(universe)
    print(f"\nTest batch actual cost: ${batch_cost:.4f} for {len(test_batch)} events "
          f"(${cost_per_event:.4f}/event, 2 real calls/event before any retries)")
    print(f"PROJECTED cost for the full {len(universe)}-event population: ${projected_full_cost:.2f}")

    if projected_full_cost > COST_CEILING_USD:
        print(f"\n*** PROJECTED FULL-POPULATION COST (${projected_full_cost:.2f}) EXCEEDS THE "
              f"${COST_CEILING_USD:.2f} CEILING. STOPPING HERE -- NOT running the full "
              f"{len(universe)}-event population without explicit budget confirmation. ***")
        print(f"Reporting results from the {len(test_batch)}-event test batch only "
              f"(actual spend: ${batch_cost:.4f}).")
        final_predictions_source = batch_results
    else:
        print(f"\nProjected cost is within the ${COST_CEILING_USD:.2f} ceiling -- proceeding is possible, "
              f"but stopping here anyway per instruction to report back before any further spend.")
        final_predictions_source = batch_results

    # ======================================================================
    # Evaluate the test batch via node_identification_metrics.py directly.
    # ======================================================================
    predictions = [
        {"node_id": nid, "predicted_technique": r["technique_id"],
         "technique_confidence": r["technique_confidence"],
         "node_classification_confidence": 1.0,  # no HGNN stage in her method; N/A, set to 1.0
         "resolution_path": r["resolution_path"]}
        for nid, r in final_predictions_source.items()
    ]
    batch_universe = set(test_batch)
    batch_true_label = {n: t for n, t in true_label_by_node.items() if n in batch_universe}
    node_id_result = compute_node_identification_metrics(batch_universe, batch_true_label, predictions)

    print(f"\n{'='*90}\nEVALUATION (test batch, {len(test_batch)} events)\n{'='*90}")
    print("--- RAW ---")
    print(json.dumps(node_id_result["raw"], indent=2, default=str))
    print("--- IDENTITY-FILTERED ---")
    print(json.dumps(node_id_result["identity_filtered"], indent=2, default=str))

    classification_counts = defaultdict(int)
    for r in final_predictions_source.values():
        classification_counts[r["technique_id"] or "no_match"] += 1
    print(f"\nClassification distribution (sanity check): {dict(classification_counts)}")

    with open(str(FORENSIQ_ROOT / "phase8/_baseline_adediran_results.json"), "w", encoding="utf-8") as f:
        json.dump({
            "test_batch_size": len(test_batch), "test_batch_cost_usd": batch_cost,
            "full_population_size": len(universe), "projected_full_cost_usd": projected_full_cost,
            "predictions": {nid: r for nid, r in final_predictions_source.items()},
            "metrics": node_id_result,
        }, f, indent=2, default=str)
    print(f"\nWrote results to phase8\\_baseline_adediran_results.json")
