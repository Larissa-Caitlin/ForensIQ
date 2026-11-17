"""
ForensIQ Phase 8, Step 2a - rule-based-without-HGNN baseline: node
classification stage.

ABLATION, not a standalone system: this module is a drop-in replacement
for ONLY the HGNN node-classification stage (Phase 5). Every other stage
-- RL triage (policy_checkpoint_v2.pt), MITRE mapping (mitre_lookup_table
+ fallback_trigger + rag_fallback, unmodified), and ordering assignment
(assign_ordering_positions.py's tie-breaking logic, unmodified) -- is
reused exactly as built, so the comparison isolates the HGNN's specific
contribution.

CONTRACT: same as the HGNN's own contract at this stage -- given a raw
event, return (flagged: bool, node_classification_confidence: float).
flagged=False means "never enters the pipeline" (same as HGNN prob<=0.5
never entering train_node_ids' flagged set). This is checked against the
SAME universe of events the HGNN sees (all training nodes in scope), not
filtered by RL triage's admit/defer/discard decision -- confirmed by
reading run_resolve_technique.py: the real HGNN's own flagged_ids is
train_node_ids filtered by probability alone, with no RL-decision gating
anywhere in that path. "Takes RL-triaged nodes as input, same as the HGNN
does" is satisfied in the sense that both operate over the same node
population RL triage also independently processes -- not that RL's output
literally filters this classifier's input, because it doesn't for the
real HGNN either.

RULE (reused, not newly invented): a node is flagged if EITHER
  (a) its (eventSource, eventName) key exists in mitre_lookup_table.
      LOOKUP_TABLE -- i.e. it matches one of the Stratus-documented event
      patterns for one of the 5 locked techniques, OR
  (b) its eventName is in fallback_trigger.AMBIGUOUS_EVENT_FAMILIES --
      i.e. Phase 5's own already-documented finding that these names carry
      high positive rate by name alone (SendCommand, GetCommandInvocation,
      GetCallerIdentity, etc.)

*** METHODOLOGICAL FLAG, per explicit instruction to disclose this: ***
condition (a) reuses mitre_lookup_table.LOOKUP_TABLE -- content that is
STRUCTURALLY PART OF THE DOWNSTREAM MITRE-MAPPING STAGE, not a generic,
technique-agnostic "does this look attack-relevant" signal the way the
HGNN's learned graph-structural representation is. Using it here means
this heuristic's "node classification" decision is partly informed by
technique-specific pattern knowledge that a truly independent rule-based
classifier (built from first principles, e.g. off-hours access, unusual
API burst rate, new-IP signals) would not have access to. This is a real
boundary crossing, disclosed here rather than left implicit -- it likely
inflates this baseline's apparent precision on the SAME event types the
deterministic table already resolves deterministically (a node flagged
via condition (a) is, by construction, guaranteed to have a table entry,
so it will essentially always resolve deterministically downstream, never
via "no_table_entry"). See PHASE8_BASELINE_RULEBASED_STATUS.md for the
full discussion and its effect on the resolution_path distribution.

CONFIDENCE: fixed at 1.0 for any flagged node (the rule is a deterministic
match-or-not, not a continuous score). Consequence, also disclosed: with
node_classification_confidence always 1.0, every flagged node trivially
clears fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD (0.70) --
meaning this baseline can structurally NEVER produce a
fallback_reason=="low_node_confidence" case, unlike the real HGNN (which
produced 284 such cases in the full population, because its confidence is
a real continuous probability that sometimes falls in the 0.5-0.70 band).
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import sys

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from mitre_lookup_table import LOOKUP_TABLE
from fallback_trigger import AMBIGUOUS_EVENT_FAMILIES

HEURISTIC_CONFIDENCE = 1.0


def classify_node_heuristic(event: dict) -> tuple:
    """Returns (flagged, node_classification_confidence)."""
    key = (event.get("eventSource", ""), event.get("eventName", ""))
    event_name = event.get("eventName", "")
    if key in LOOKUP_TABLE:
        return True, HEURISTIC_CONFIDENCE, "lookup_table_match"
    if event_name in AMBIGUOUS_EVENT_FAMILIES:
        return True, HEURISTIC_CONFIDENCE, "ambiguous_family_match"
    return False, 0.0, None
