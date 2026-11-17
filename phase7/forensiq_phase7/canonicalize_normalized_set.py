"""
ForensIQ Phase 7 - Phase 2 normalized-output canonicalization for custody
sealing (stage_index 0).

Seals the six real Phase 2 output files under phase2\\normalized\\:
  nodes_iam_principal.jsonl, nodes_s3_bucket.jsonl, nodes_ec2_instance.jsonl,
  nodes_session.jsonl, nodes_api_action.jsonl, edges.jsonl
ground_truth.jsonl is deliberately excluded -- labels stay separate from
sealed pipeline data, same as every other stage in this project never
embeds ground truth into node objects.

Node identifier: all five node-type files use "node_id" as their key
field (confirmed by inspection -- not assumed). Each node-type list is
sorted by node_id (lexicographic) before hashing.

Edge sort key: edges.jsonl rows are {"edge_type", "source", "target",
"attrs"} -- no independent edge id exists. Sort key chosen:
(source, target, edge_type, json.dumps(attrs, sort_keys=True)) --
primarily by the two endpoints (the natural graph-connection identity),
then edge_type, then a canonical serialization of attrs as a final
tiebreak so even fully-duplicate edges (confirmed to exist in this file,
e.g. two identical TARGETS rows for the same source/target/attrs) sort
into a stable, well-defined (if not individually distinguishable) order.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[2])
import json
from pathlib import Path

PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))

NODE_TYPE_FILES = {
    "iam_principal": "nodes_iam_principal.jsonl",
    "s3_bucket": "nodes_s3_bucket.jsonl",
    "ec2_instance": "nodes_ec2_instance.jsonl",
    "session": "nodes_session.jsonl",
    "api_action": "nodes_api_action.jsonl",
}
EDGES_FILE = "edges.jsonl"


def _load_jsonl(path: Path) -> list:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def canonicalize_normalized_set(base_dir: Path = PHASE2_DIR) -> dict:
    """
    Load all six real Phase 2 output files and produce a deterministically-
    ordered plain dict structure, suitable for custody.canonicalize()
    (JSON-encoded with sort_keys=True before hashing).
    """
    node_types_out = {}
    for ntype, fname in NODE_TYPE_FILES.items():
        rows = _load_jsonl(base_dir / fname)
        rows_sorted = sorted(rows, key=lambda r: r["node_id"])
        node_types_out[ntype] = rows_sorted

    edges = _load_jsonl(base_dir / EDGES_FILE)
    edges_sorted = sorted(
        edges,
        key=lambda e: (e["source"], e["target"], e["edge_type"],
                        json.dumps(e.get("attrs", {}), sort_keys=True)),
    )

    return {"node_types": node_types_out, "edges": edges_sorted}


if __name__ == "__main__":
    import hashlib

    def compute_stage_output_hash(stage_output) -> str:
        """Inlined copy of custody.py's hash logic -- see canonicalize_graph.py
        for why (avoids this determinism-only check needing the
        `cryptography` package)."""
        payload = json.dumps(stage_output, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    print("Loading all six normalized files (independent load #1)...")
    canon1 = canonicalize_normalized_set()
    hash1 = compute_stage_output_hash(canon1)

    print("Loading all six normalized files (independent load #2)...")
    canon2 = canonicalize_normalized_set()
    hash2 = compute_stage_output_hash(canon2)

    print(f"\nnode counts: { {k: len(v) for k, v in canon1['node_types'].items()} }")
    print(f"edge count: {len(canon1['edges'])}")
    print(f"\nstage_output_hash from load #1: {hash1}")
    print(f"stage_output_hash from load #2: {hash2}")
    print(f"IDENTICAL (reproducible across repeated loads): {hash1 == hash2}")
