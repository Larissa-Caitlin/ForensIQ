"""
ForensIQ Phase 8, Step 2c - Adediran et al. 2026 baseline: knowledge base.

Reuses rag_fallback.TECHNIQUE_CORPUS as-is (per locked decision #3: "Reuse
mitre_lookup_table.py's existing technique definitions and fallback_
trigger.py's existing structure... rather than building new closed-world
logic from scratch") rather than re-authoring technique descriptions.

SUBSTITUTIONS, stated explicitly (decision #2):
  - Her knowledge base = MITRE ATT&CK Enterprise Cloud matrices + AWS
    Threat Technique Catalogue + web-crawled recent blogs. This
    reimplementation uses MITRE ATT&CK (TECHNIQUE_CORPUS's own MITRE
    source URLs) + Stratus Red Team's detonation documentation IN PLACE
    OF the AWS Threat Technique Catalogue -- this project's existing
    corpus was built from Stratus's docs, not AWS's own catalogue.
    Functionally similar role (documented, source-cited technique
    mechanics), not a literal 1:1 source substitution -- stated plainly,
    not silently treated as equivalent.
  - The web-crawled "recent blogs" component is EXCLUDED ENTIRELY. This is
    a reproducibility-driven scope reduction: a live web-crawl step would
    make this baseline's knowledge base non-reproducible run-to-run (blog
    content changes/disappears over time), and building a static
    blog-snapshot corpus was out of scope for this validation step.
  - Technique scope is closed-world (this project's 5 known techniques +
    no_match), not the full MITRE Enterprise Cloud matrix her paper
    targets -- per locked decision #3, matching every other baseline's
    scope in this project.

CHUNKING: each technique's corpus entry (name, tactic, description,
sources) is treated as ONE retrieval chunk -- the entries are already
short, single-topic, and non-overlapping (no sub-chunking needed or
useful at this scale: 5 chunks total).
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import sys

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from rag_fallback import TECHNIQUE_CORPUS, NO_MATCH_OPTION_WORDING, RAG_TECHNIQUE_IDS, RAG_NO_MATCH

_STOPWORDS = {
    "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "with", "is", "are",
    "this", "that", "was", "were", "be", "by", "as", "at", "it", "its", "from", "via",
}


def _tokenize(text: str) -> set:
    return {w.strip(".,()\"'-:") .lower() for w in text.split()} - _STOPWORDS


CHUNK_TOKENS = {
    tid: _tokenize(f"{info['name']} {info['tactic']} {info['description']}")
    for tid, info in TECHNIQUE_CORPUS.items()
}


def retrieve_top_k(query: str, k: int = 3) -> list:
    """Simple lexical (keyword-overlap) retrieval over the 5-chunk corpus --
    no embedding infrastructure was available/specified as required, and
    with only 5 chunks total, keyword overlap is a legitimate, cheap,
    reproducible retrieval method that genuinely uses stage 1's query
    output to narrow stage 2's context (not just always including all 5,
    which would collapse this into a single-stage design and wouldn't be
    a faithful two-stage reimplementation). Returns technique_ids, ranked
    by descending overlap count, ties broken by corpus dict order.
    """
    query_tokens = _tokenize(query)
    scored = [
        (tid, len(query_tokens & CHUNK_TOKENS[tid]))
        for tid in TECHNIQUE_CORPUS
    ]
    scored.sort(key=lambda t: -t[1])
    return [tid for tid, _score in scored[:k]]
