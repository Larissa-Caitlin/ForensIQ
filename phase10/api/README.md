# ForensIQ live API (Phase 10h)

A small, read-only Flask backend that serves `phase10/app`'s data live from
the real pipeline artifacts, instead of the static `app/data/*.json`
snapshots the frontend used before. Every route re-reads its underlying
file(s) through `sources.py`'s mtime-gated cache: a real pipeline rerun is
picked up on the next request with no server restart, but an unchanged file
isn't re-parsed from disk on every request either.

**Nothing here writes to `graph.pt`, `ground_truth.jsonl`, the custody
ledger, or any Phase 1-9 artifact.** The only files this backend ever
touches are read-only opens.

## Run it

```
D:\forensiq\venv\Scripts\python.exe D:\forensiq\phase10\api\server.py
```

Serves on `http://localhost:5001`. Requires Flask (already added to the
project venv — `pip install flask`, ~5 small packages, no ASGI server
needed).

## Endpoints

| Route | Returns |
|---|---|
| `GET /api/incidents` | `{incidents: [...]}` — same shape as the old `manifest.json`, plus a `tier` field per incident (previously a separate `incident_tiers.json` fetch) |
| `GET /api/incidents/<short_id>` | Full reconstructed timeline for one incident — same shape as the old `app/data/<id>.json` |
| `GET /api/stats` | Dashboard summary stats, computed fresh each call, plus a `full_graph` sub-object read live from `graph.pt` via `torch.load` |
| `GET /api/custody/<short_id>` | **Live** custody-chain verification — re-runs `phase7/forensiq_phase7/verify.py`'s real Ed25519 + hash-chain check against the ledger on disk every call, not a cached prior result |
| `GET /api/health` | `{ok: true}` liveness check |

## Scope

Serves the **same 12 incidents** the old static export covered (the 7
training incidents `PHASE10B_SELECTION_REPORT.md` selected for diversity +
all 5 held-out incidents) — not all 19 training-eligible incidents.
`mitre_mapping_results_final.jsonl` only has real Phase 6 technique/ordering
resolution for these 7 training incidents' events; resolving the other 12
would mean re-running Phase 6/8 pipeline stages, which is out of scope for
this frontend-adjacent change. "Live" here means *recomputed from the real
source files on every request*, not *expanded to a larger incident set*.

## Performance

Response times measured against real artifacts on this machine (Phase 10j,
after both the custody-threading fix and the ordering-index disk cache):

| Route | Cold (first call after server start) | Warm (cache hit) |
|---|---|---|
| `/api/incidents` | ~0.5-0.85s | ~0.3-0.7s |
| `/api/incidents/<id>` | ~0.4s | ~0.3-0.4s |
| `/api/custody/<id>` × 12, parallel | ~25-30ms total | ~25-30ms total |
| `/api/stats` | ~6.2s (first `torch.load(graph.pt)` + first custody verify) | ~0.7-0.8s |

**Dashboard cold load (`/api/incidents` + 12 parallel custody checks, what a
fresh page load actually waits on): ~0.5-0.9s**, down from ~6-10s before
Phase 10i's custody-threading fix and ~1.4-4.5s in between.

Two fixes got it there, in order:

1. **Custody threading (Phase 10i).** `server.py` runs `threaded=True`.
   `GroundTruthGuard` (`sources.py`) still monkeypatches `builtins.open`
   process-wide during its `with` block, but every guarded read in this
   codebase funnels through one lock-protected function
   (`ground_truth_pass_id_by_event`), which is what actually makes
   concurrent requests safe — not single-threading the whole server.
   `/api/custody/<short_id>` was found to still indirectly depend on that
   guard (via identity resolution for training incidents) and was fixed to
   resolve incident identity through a small cached lookup instead, so it
   never touches the guard at request time. Confirmed empirically (zero
   calls to the guarded function across all 12 incidents' custody checks).
   `/api/incidents` and `/api/incidents/<id>` still call the guard on every
   request (they need real per-event ground-truth filtering) and remain
   correct under threading via that same lock.

2. **Persisted ordering-index cache (Phase 10j).** `build_global_ordering_index()`
   (from `phase2/normalize.py`) decompresses and JSON-parses all 2,869 raw
   CloudTrail `.json.gz` files under `phase1/ct-logs-final` (6.6MB
   compressed, 32,819 records) to build a `{source_ref: sequence_position}`
   map — profiled at ~0.6-0.9s, the single largest piece of a cold
   `/api/incidents` call. Since that corpus is sealed historical evidence
   (never regenerated after a campaign run — the same fact that already
   justified caching it for a server process's lifetime), its OUTPUT is a
   pure, deterministic function of files that don't change. `sources.py`
   now persists the result to `phase10/api/_cache/global_order_index.json`
   (3.2MB, ~8ms to read back) validated by a cheap fingerprint (file
   count + total bytes + max mtime — a `stat()`-only pass, ~0.1s, no file
   content re-read) rather than re-scanning the full corpus on every
   process restart. A fingerprint mismatch (a genuine Phase 1 rerun) or a
   missing/corrupt cache file both correctly fall back to a full rebuild —
   verified directly, not assumed. Writes only to `phase10/api/_cache/` —
   never touches `phase1/ct-logs-final` or any pipeline artifact.

`/api/stats`'s ~6.2s cold cost (first `torch.load(graph.pt)`) is separate
and untouched by either fix — out of scope for what was asked here, and
not on the dashboard's critical path (the dashboard doesn't call
`/api/stats` at all; only a hypothetical stats-page caller would pay it,
once per process).

## Legacy static export (still works, now optional)

The original `extract_multi_incident_data.py` / `extract_heldout_incident_data.py`
/ `build_manifest.py` scripts are untouched and still produce
`app/data/*.json`. Someone without the venv running (or who wants a frozen
snapshot to hand off, e.g. for offline use) can still generate and serve
those static files — the frontend only needs `phase10/api/server.py`
running if it's pointed at the live API, which is now the default (see
`app/README.md`).
