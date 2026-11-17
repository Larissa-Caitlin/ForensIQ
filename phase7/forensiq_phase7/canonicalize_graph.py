"""
ForensIQ Phase 7 - graph.pt canonicalization for custody sealing.

graph.pt is a PyTorch HeteroData object -- not directly JSON-serializable,
and its tensor row/column order reflects however build_graph.py happened
to iterate when the file was originally built, not any semantically
meaningful or independently-reproducible order. Confirmed empirically
(see determinism check in the accompanying report): loading the SAME
graph.pt file twice in this session produces byte-identical tensors, so
sealing straight off torch.load() would not itself be non-reproducible
*for this exact file*. But that only proves the .pt file's own bytes are
stable -- it says nothing about whether a hypothetical future rebuild
(re-running build_graph.py) would reproduce the same row order, and the
seal is supposed to attest to the graph's CONTENT, not to today's
particular on-disk row ordering. So canonicalize_graph() explicitly sorts
by a stable id rather than relying on load order, per the locked
instruction.

Node ordering: each node type has a node_id_index_<type>.json file
(row index -> node_id) already produced by Phase 3 -- reused here as the
stable id, not invented. Nodes are re-emitted sorted by node_id
(lexicographic).

Edge ordering: each edge_index tensor is (2, E) -- [src_row, dst_row].
Re-expressed as a list of (src_node_id, dst_node_id) tuples, then sorted
lexicographically by (src_node_id, dst_node_id). This is what makes the
edge list's canonical form independent of whatever order build_graph.py
happened to append edges in.

Edge attributes: only ("api_action","NEXT","api_action") carries
edge_attr in this graph (confirmed against FULL_RELATIONS in every
Phase 6 script) -- reordered by the same permutation as its edge_index
so attribute-to-edge correspondence survives the sort.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[2])
import json
from pathlib import Path

PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))

FULL_NODE_TYPES = ["api_action", "iam_principal", "ec2_instance", "s3_bucket", "session"]
FULL_RELATIONS = [
    ("api_action", "PERFORMED_BY", "iam_principal"), ("iam_principal", "rev_PERFORMED_BY", "api_action"),
    ("api_action", "TARGETS", "ec2_instance"), ("ec2_instance", "rev_TARGETS", "api_action"),
    ("api_action", "TARGETS", "s3_bucket"), ("s3_bucket", "rev_TARGETS", "api_action"),
    ("session", "BELONGS_TO", "iam_principal"), ("iam_principal", "rev_BELONGS_TO", "session"),
    ("api_action", "ISSUED_IN", "session"), ("session", "rev_ISSUED_IN", "api_action"),
    ("api_action", "CREATES", "session"), ("session", "rev_CREATES", "api_action"),
    ("api_action", "NEXT", "api_action"),
]


def _load_id_index(ntype: str) -> dict:
    """row index (int) -> node_id (str), for one node type."""
    with open(PHASE3_GRAPH_DIR / f"node_id_index_{ntype}.json", encoding="utf-8") as f:
        id_to_idx = json.load(f)
    return {v: k for k, v in id_to_idx.items()}


def canonicalize_graph(data) -> dict:
    """
    Convert a HeteroData object into a plain, deterministically-ordered
    dict/list structure suitable for custody.canonicalize() (which
    JSON-encodes it with sort_keys=True before hashing).

    Returns:
      {
        "node_types": {ntype: {"node_id": [...sorted...], "x": [[...], ...]}},
        "edge_types": {"src|rel|dst": {"edges": [[src_id, dst_id], ...sorted...],
                                        "edge_attr": [[...], ...] or None}},
      }
    """
    idx_to_id = {ntype: _load_id_index(ntype) for ntype in FULL_NODE_TYPES}

    node_types_out = {}
    for ntype in FULL_NODE_TYPES:
        x = data[ntype].x
        n = x.shape[0]
        id_map = idx_to_id[ntype]
        # sort row indices by their node_id
        order = sorted(range(n), key=lambda i: id_map[i])
        node_types_out[ntype] = {
            "node_id": [id_map[i] for i in order],
            "x": [x[i].tolist() for i in order],
        }

    edge_types_out = {}
    for rel in FULL_RELATIONS:
        src_type, rel_name, dst_type = rel
        key = f"{src_type}|{rel_name}|{dst_type}"
        ei = data[rel].edge_index
        n_edges = ei.shape[1]
        src_ids = idx_to_id[src_type]
        dst_ids = idx_to_id[dst_type]

        edge_attr = None
        if hasattr(data[rel], "edge_attr") and data[rel].edge_attr is not None:
            edge_attr = data[rel].edge_attr

        pairs = []
        for e in range(n_edges):
            s = src_ids[int(ei[0, e])]
            d = dst_ids[int(ei[1, e])]
            attr = edge_attr[e].tolist() if edge_attr is not None else None
            pairs.append((s, d, attr))

        pairs.sort(key=lambda t: (t[0], t[1]))

        edge_types_out[key] = {
            "edges": [[s, d] for s, d, _ in pairs],
            "edge_attr": [a for _, _, a in pairs] if edge_attr is not None else None,
        }

    return {"node_types": node_types_out, "edge_types": edge_types_out}


if __name__ == "__main__":
    import torch
    import hashlib

    def compute_stage_output_hash(stage_output) -> str:
        """Inlined copy of custody.py's canonicalize()+compute_stage_output_hash()
        logic (JSON sort_keys encode -> SHA-256 hex), to avoid this
        determinism-only check depending on the `cryptography` package
        (custody.py imports keys.keygen at module level, which needs it;
        this venv has torch but not cryptography -- see report). Identical
        behavior to the real functions for any non-bytes input, which is
        all canonicalize_graph() ever produces."""
        payload = json.dumps(stage_output, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    print("Loading graph.pt (independent load #1)...")
    data1 = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)
    canon1 = canonicalize_graph(data1)
    hash1 = compute_stage_output_hash(canon1)

    print("Loading graph.pt (independent load #2, fresh torch.load call)...")
    data2 = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)
    canon2 = canonicalize_graph(data2)
    hash2 = compute_stage_output_hash(canon2)

    print(f"\nstage_output_hash from load #1: {hash1}")
    print(f"stage_output_hash from load #2: {hash2}")
    print(f"IDENTICAL (reproducible across repeated loads): {hash1 == hash2}")

    # Extra robustness check: manually shuffle load #2's tensors BEFORE
    # canonicalizing, to prove the sort -- not accidental load-order
    # stability -- is what makes this reproducible.
    print("\nRobustness check: manually shuffling data2's node/edge order "
          "before canonicalizing, to confirm the SORT (not load order) "
          "is what guarantees reproducibility...")
    import random
    random.seed(42)
    inv_perm = {}  # ntype -> tensor mapping OLD row index -> NEW row index
    for ntype in FULL_NODE_TYPES:
        n = data2[ntype].x.shape[0]
        perm = torch.randperm(n)  # new_row i <- old_row perm[i]
        data2[ntype].x = data2[ntype].x[perm]
        old_map = _load_id_index(ntype)
        new_map = {new_i: old_map[int(old_i)] for new_i, old_i in enumerate(perm.tolist())}
        globals()[f"_shuffled_map_{ntype}"] = new_map
        ip = torch.empty(n, dtype=torch.long)
        ip[perm] = torch.arange(n)  # ip[old_row] = new_row
        inv_perm[ntype] = ip

    # Patch _load_id_index IN THIS SAME MODULE NAMESPACE (not via a second
    # `import canonicalize_graph as selfmod`, which -- since this script is
    # executing as __main__ -- would create a SEPARATE module object with
    # its own globals, so patching it would silently not affect the
    # canonicalize_graph() call below. Confirmed the hard way: an earlier
    # version of this test did exactly that and produced a spurious
    # "non-reproducible" result.
    _orig = globals()["_load_id_index"]
    globals()["_load_id_index"] = lambda ntype: globals()[f"_shuffled_map_{ntype}"]

    # CRITICAL: edge_index stores ROW INDICES into each node type's x
    # tensor. Shuffling a node type's rows without remapping every
    # edge_index entry that references it (via the inverse permutation)
    # would make edges point at the wrong node after the shuffle -- caught
    # the hard way (see report): an earlier version of this test shuffled
    # node rows but not the edge_index values referencing them, producing
    # a spurious hash mismatch that looked like a canonicalization bug but
    # was actually just a broken test (edges silently pointing at the
    # wrong node post-shuffle).
    for rel in FULL_RELATIONS:
        src_type, rel_name, dst_type = rel
        ei = data2[rel].edge_index.clone()
        ei[0] = inv_perm[src_type][ei[0]]
        ei[1] = inv_perm[dst_type][ei[1]]
        n_edges = ei.shape[1]
        eperm = torch.randperm(n_edges)
        data2[rel].edge_index = ei[:, eperm]
        if hasattr(data2[rel], "edge_attr") and data2[rel].edge_attr is not None:
            data2[rel].edge_attr = data2[rel].edge_attr[eperm]

    canon3 = canonicalize_graph(data2)
    hash3 = compute_stage_output_hash(canon3)
    globals()["_load_id_index"] = _orig

    print(f"stage_output_hash from load #2, AFTER manual shuffle + re-canonicalize: {hash3}")
    print(f"IDENTICAL to unshuffled hash (proves sort, not load order, is doing the work): {hash1 == hash3}")
