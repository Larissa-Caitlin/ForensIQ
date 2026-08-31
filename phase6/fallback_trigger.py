"""
ForensIQ — Phase 6: RAG Fallback Trigger Logic and Output Schema
===================================================================

Consumes mitre_lookup_table.lookup() results plus HGNN node-classification
output (from hgnn_checkpoint_final_without_triage.pt — the trustworthy
artifact, per Phase 5) and decides, per flagged API Action node, whether the
deterministic table resolves it or whether it needs to go to RAG fallback.

THRESHOLD (per Larissa's review, adjustment 2):
NODE_CONFIDENCE_FALLBACK_THRESHOLD is set now, before any fallback-rate
numbers have been run, so it cannot become an after-the-fact-chosen value
picked once we can see how many events would fall below it.

Value: 0.70 (on the HGNN node-classification head's positive-class
probability, 0.0-1.0). Placeholder-status: NOT yet tuned. Per the same
HeldOutGuard discipline used throughout the project, if this value needs
adjusting, it may ONLY be adjusted by looking at fallback-rate behavior on
TRAINING incidents (via ground_truth.jsonl), exactly like the lookup
table's own coverage check — never against the 5 held-out incidents
(c03bae7d, 8bc379a5, 794cee0d, 4b50e67a, b3797aa3). Any change to this
constant must be logged with a one-line justification in the git history of
this file, same convention as Phase 5's documented-not-smoothed-over
limitations.
"""

from dataclasses import dataclass, field
from typing import Literal, Optional

from mitre_lookup_table import lookup, TechniqueMapping

# ---------------------------------------------------------------------
# Fallback trigger constants
# ---------------------------------------------------------------------

NODE_CONFIDENCE_FALLBACK_THRESHOLD = 0.70  # placeholder, see module docstring

# Event-name families Phase 5 already identified as intrinsically
# label-ambiguous by name alone (SSM / IAM-persistence families,
# 45-68% positive rate by name alone, 63% of Phase 5's node-classification
# FNs traced to this family in incident 794cee0d specifically). These
# ALWAYS route to fallback regardless of table match or confidence, because
# resolving them correctly requires context the deterministic table
# structurally cannot see (it looks at one event at a time).
AMBIGUOUS_EVENT_FAMILIES: set[str] = {
    "SendCommand",
    "GetCommandInvocation",
    "ListCommandInvocations",
    "StartSession",          # SSM Session Manager family
    "ResumeSession",
    "GetCallerIdentity",     # shared between discovery and credential-theft
                              # techniques; see mitre_lookup_table.py entry
                              # for why this specific event is structurally
                              # ambiguous even with the AssumedRole predicate
    "CreateAccessKey",       # shared across multiple persistence techniques
                              # in Stratus's own catalog (iam-backdoor-user
                              # vs. broader IAM persistence); not one of our
                              # five locked techniques by itself, kept here
                              # defensively in case it appears as background
                              # noise the HGNN flags
}

FallbackReason = Literal[
    "no_table_entry",
    "ambiguous_predicates",
    "low_node_confidence",
    "known_ambiguous_family",
]


@dataclass
class MitreMappingResult:
    """Per-node output record. This is what Phase 7 (custody sealing) and
    the eventual Results section consume.

    node_classification_confidence is carried forward per Larissa's review
    (adjustment 3): kept SEPARATE from technique_confidence, and explicitly
    tagged with which HGNN checkpoint variant produced it, so that if Phase
    6 mapping quality later appears to vary with node-classification
    confidence, that's traceable back to the HGNN layer rather than buried
    inside a single blended confidence number.
    """
    event_id: str
    technique_id: Optional[str]              # None if unresolved even after fallback
    technique_name: Optional[str]
    tactic: Optional[str]
    technique_confidence: float               # confidence of THIS mapping step
    resolution_path: Literal["deterministic", "rag_fallback", "unresolved"]
    fallback_reason: Optional[FallbackReason]

    # --- carried forward from the HGNN layer, per adjustment 3 ---
    node_classification_confidence: float     # HGNN's own P(attack-relevant)
    hgnn_checkpoint_variant: Literal["without_triage", "with_triage"]

    # --- ordering fields (populated by the ordering stage, Phase 6 Step 4 --
    # assign_ordering_positions.py -- not here; resolve_technique() never
    # touches these three) ---
    ordering_position: Optional[int] = None
    ordering_source: Optional[Literal[
        "timestamp", "burst_unordered", "delivery_order_tiebreak", "technique_documented_precedence"
    ]] = None
    # Day 7 edge-scoring head's raw pairwise output (mean precedes-probability
    # against the rest of a same-second tie group), retained as SUPPLEMENTARY
    # metadata only -- e.g. for the journal extension's TARGETS/ordering
    # discussion. Per Step 4's revision, this NEVER decides ordering_position:
    # the head was found to produce a demonstrated-backwards result on a real
    # same-second cross-event-type tie (ListObjectVersions vs. DeleteObject)
    # and was disqualified from that role. Populated whenever a same-second
    # tie group was encountered for this node (regardless of how position was
    # ultimately decided for it), None otherwise -- never synthesized.
    edge_score_signal: Optional[float] = None


def resolve_technique(
    event: dict,
    node_classification_confidence: float,
    hgnn_checkpoint_variant: str = "without_triage",
) -> MitreMappingResult:
    """Single entry point Phase 6 calls per flagged API Action node.

    Order of checks matters and is deliberately conservative: an event only
    resolves deterministically if it clears ALL of (a) known-ambiguous-
    family exclusion, (b) a clean single-match table lookup, and (c)
    sufficient node-classification confidence. Any one failure routes to
    RAG fallback rather than the table quietly guessing.
    """
    event_id = event.get("eventID", "")
    event_name = event.get("eventName", "")

    # (a) Known-ambiguous-family check — takes priority over table lookup
    # entirely, since Phase 5 already established these names carry
    # insufficient signal on their own regardless of what the table says.
    if event_name in AMBIGUOUS_EVENT_FAMILIES:
        return MitreMappingResult(
            event_id=event_id,
            technique_id=None,
            technique_name=None,
            tactic=None,
            technique_confidence=0.0,
            resolution_path="rag_fallback",
            fallback_reason="known_ambiguous_family",
            node_classification_confidence=node_classification_confidence,
            hgnn_checkpoint_variant=hgnn_checkpoint_variant,
        )

    # (b) Low node-classification confidence — don't even attempt to map a
    # technique for a node the HGNN itself wasn't confident is attack-
    # relevant in the first place.
    if node_classification_confidence < NODE_CONFIDENCE_FALLBACK_THRESHOLD:
        return MitreMappingResult(
            event_id=event_id,
            technique_id=None,
            technique_name=None,
            tactic=None,
            technique_confidence=0.0,
            resolution_path="rag_fallback",
            fallback_reason="low_node_confidence",
            node_classification_confidence=node_classification_confidence,
            hgnn_checkpoint_variant=hgnn_checkpoint_variant,
        )

    # (c) Deterministic table lookup
    mapping: Optional[TechniqueMapping] = lookup(event)
    if mapping is None:
        # Distinguish "no entry at all" from "entry existed but predicates
        # were ambiguous" for honest fallback-rate reporting later — both
        # currently produce the same lookup() return value (None), so we
        # re-check membership to label the reason correctly.
        key = (event.get("eventSource", ""), event_name)
        from mitre_lookup_table import LOOKUP_TABLE
        reason: FallbackReason = (
            "ambiguous_predicates" if key in LOOKUP_TABLE else "no_table_entry"
        )
        return MitreMappingResult(
            event_id=event_id,
            technique_id=None,
            technique_name=None,
            tactic=None,
            technique_confidence=0.0,
            resolution_path="rag_fallback",
            fallback_reason=reason,
            node_classification_confidence=node_classification_confidence,
            hgnn_checkpoint_variant=hgnn_checkpoint_variant,
        )

    # Clean deterministic resolution.
    return MitreMappingResult(
        event_id=event_id,
        technique_id=mapping.technique_id,
        technique_name=mapping.technique_name,
        tactic=mapping.tactic,
        technique_confidence=1.0,  # deterministic match: full confidence by
                                    # construction, distinct from node conf.
        resolution_path="deterministic",
        fallback_reason=None,
        node_classification_confidence=node_classification_confidence,
        hgnn_checkpoint_variant=hgnn_checkpoint_variant,
    )


def rag_fallback_stub(event: dict, reason: FallbackReason) -> MitreMappingResult:
    """Placeholder for the RAG/LLM fallback call — not implemented yet.

    When implemented: this is the ONLY point in the Phase 6 pipeline where
    an LLM may appear, per the locked design (LLMs excluded from the core
    analytical pipeline). Its output must still populate
    technique_confidence honestly (RAG-derived confidence, typically lower
    trust than a deterministic match — do not default it to 1.0), and
    resolution_path must stay "rag_fallback" so downstream consumers (Phase
    7 custody sealing, Results section fallback-rate reporting) can tell
    deterministic and RAG-derived mappings apart.
    """
    raise NotImplementedError(
        "RAG fallback not yet implemented — this stub exists so "
        "resolve_technique()'s fallback path has a defined next step to "
        "call once the RAG layer is built."
    )
