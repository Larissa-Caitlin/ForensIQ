#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 2b - homogeneous graph collapse for the Alharthi
(2024) reimplementation.

Alharthi (2024) Section VI-C describes standard (untyped) message-passing
over a single node/edge type -- not this project's own heterogeneous
HeteroConv architecture. Building a genuinely homogeneous graph (not just
using the heterogeneous one and pretending) is what makes "heterogeneous
vs. homogeneous" a real, tested claim rather than an assumed one, per the
locked design decision.

Does NOT modify graph.pt -- writes a separate artifact, homogeneous_graph.pt.

COLLAPSE:
  - Node types: all 5 (api_action, iam_principal, ec2_instance, s3_bucket,
    session) merged into ONE type, in a single contiguous index space
    (api_action first, in its original order, then the other 4 types in a
    fixed order -- see NODE_TYPE_ORDER below). Original type + original
    index are kept as metadata (node_origin_type, node_origin_id) for
    evaluation bookkeeping ONLY -- never fed to the model as a feature
    (that would silently reintroduce type information into a supposedly
    type-agnostic graph).
  - Features: each type's own feature vector is REUSED UNCHANGED (per
    locked decision #1 -- no new feature engineering) and zero-padded on
    the right to the max width across all 5 types (21, api_action's own
    width) so every node has a uniform-width feature vector, which a
    homogeneous graph structurally requires. This is a dimensional
    necessity of the collapse, not a new feature -- every real value a
    node already had is preserved exactly; only structurally-absent
    dimensions (e.g. an iam_principal node has no value for api_action-
    specific columns 6-20) are padded with 0.0.
  - Edges: all 13 directed relation entries in the heterogeneous graph
    (PERFORMED_BY/rev, TARGETS-ec2/rev, TARGETS-s3/rev, BELONGS_TO/rev,
    ISSUED_IN/rev, CREATES/rev, NEXT) are concatenated into ONE edge_index
    referencing the unified node index space. Edge attributes (e.g. the
    NEXT relation's time-delta features) are DROPPED ENTIRELY -- her
    Section VI-C describes standard (non-edge-conditioned) message
    passing, and this project's own EdgeConditionedNEXT layer is a
    project-specific enhancement not present in her described
    architecture. Duplicate/self edges are not deduplicated (a faithful
    concatenation of what already exists in graph.pt).
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import torch
from pathlib import Path

PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
OUTPUT_PATH = Path(str(FORENSIQ_ROOT / "phase8/homogeneous_graph.pt"))

NODE_TYPE_ORDER = ["api_action", "iam_principal", "ec2_instance", "s3_bucket", "session"]
FULL_RELATIONS = [
    ("api_action", "PERFORMED_BY", "iam_principal"), ("iam_principal", "rev_PERFORMED_BY", "api_action"),
    ("api_action", "TARGETS", "ec2_instance"), ("ec2_instance", "rev_TARGETS", "api_action"),
    ("api_action", "TARGETS", "s3_bucket"), ("s3_bucket", "rev_TARGETS", "api_action"),
    ("session", "BELONGS_TO", "iam_principal"), ("iam_principal", "rev_BELONGS_TO", "session"),
    ("api_action", "ISSUED_IN", "session"), ("session", "rev_ISSUED_IN", "api_action"),
    ("api_action", "CREATES", "session"), ("session", "rev_CREATES", "api_action"),
    ("api_action", "NEXT", "api_action"),
]


def build_homogeneous_graph():
    data = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)

    max_width = max(data[ntype].x.shape[1] for ntype in NODE_TYPE_ORDER)
    print(f"Max feature width across all 5 types: {max_width} (api_action's own width)")

    # unified index space: contiguous blocks, api_action first
    offsets = {}
    running = 0
    for ntype in NODE_TYPE_ORDER:
        offsets[ntype] = running
        running += data[ntype].x.shape[0]
    n_total_nodes = running

    x_padded = torch.zeros(n_total_nodes, max_width, dtype=torch.float32)
    node_origin_type = []
    node_origin_id = []  # original per-type index
    for ntype in NODE_TYPE_ORDER:
        x = data[ntype].x
        n, w = x.shape
        off = offsets[ntype]
        x_padded[off:off + n, :w] = x
        node_origin_type.extend([ntype] * n)
        node_origin_id.extend(range(n))

    edge_list = []
    for rel in FULL_RELATIONS:
        src_type, _, dst_type = rel
        ei = data[rel].edge_index
        src_off, dst_off = offsets[src_type], offsets[dst_type]
        shifted = torch.stack([ei[0] + src_off, ei[1] + dst_off])
        edge_list.append(shifted)
    edge_index = torch.cat(edge_list, dim=1)

    # node_id (string) per unified index, for mapping back to real events --
    # loaded from each type's own node_id_index_<type>.json
    node_id_by_unified_idx = [None] * n_total_nodes
    for ntype in NODE_TYPE_ORDER:
        with open(PHASE3_GRAPH_DIR / f"node_id_index_{ntype}.json", encoding="utf-8") as f:
            id_to_idx = json.load(f)
        idx_to_id = {v: k for k, v in id_to_idx.items()}
        off = offsets[ntype]
        n = data[ntype].x.shape[0]
        for i in range(n):
            node_id_by_unified_idx[off + i] = idx_to_id[i]

    result = {
        "x": x_padded,
        "edge_index": edge_index,
        "node_origin_type": node_origin_type,
        "node_origin_id": node_origin_id,
        "node_id_by_unified_idx": node_id_by_unified_idx,
        "offsets": offsets,
        "max_width": max_width,
        "n_total_nodes": n_total_nodes,
        "n_total_edges": edge_index.shape[1],
    }
    return result


if __name__ == "__main__":
    result = build_homogeneous_graph()
    print(f"\nHomogeneous graph built:")
    print(f"  total nodes: {result['n_total_nodes']}")
    print(f"  total edges: {result['n_total_edges']} (all originally-directed relations concatenated, "
          f"no dedup, no edge attributes retained)")
    print(f"  feature width (padded): {result['max_width']}")
    for ntype, off in result["offsets"].items():
        print(f"  {ntype}: offset={off}")
    torch.save(result, OUTPUT_PATH)
    print(f"\nSaved to {OUTPUT_PATH} (graph.pt itself untouched -- separate artifact)")
