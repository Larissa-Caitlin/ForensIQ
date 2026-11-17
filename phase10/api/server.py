"""
ForensIQ Phase 10h -- live local API for the phase10/app frontend.

Read-only. Every route re-reads its underlying real artifact(s) through
sources.py's mtime-gated cache (see that module's docstring) -- a
pipeline rerun is picked up on the next request with no server restart,
but an unchanged file isn't re-parsed from disk every time. Nothing here
writes to graph.pt, ground_truth.jsonl, the custody ledger, or any
Phase 1-9 artifact; the only file this whole change ever writes to is
its own process's stdout/log.

Run:
    venv\\Scripts\\python.exe phase10\\api\\server.py
Serves on http://localhost:5001 by default (see PORT below).
"""
import json
import os
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

from flask import Flask, Response, abort, jsonify, redirect, request, stream_with_context
from werkzeug.exceptions import HTTPException

sys.path.insert(0, str(Path(__file__).parent))
import sources    # noqa: E402
import incidents  # noqa: E402

PORT = 5001

app = Flask(__name__)


@app.after_request
def add_cors_headers(resp):
    # The frontend is served from a different origin (localhost:8000,
    # python -m http.server) than this API (localhost:5001) -- permissive
    # CORS is fine here since every route is read-only and this is a
    # local dev tool, not an internet-facing service.
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Methods"] = "GET, OPTIONS"
    return resp


@app.errorhandler(Exception)
def handle_error(err):
    if isinstance(err, HTTPException):
        return jsonify({"error": err.description, "type": type(err).__name__}), err.code
    # A forensic tool's API should never fail silently or return a bare
    # 500 with no context -- report what broke so the frontend's error
    # state (and a human reading the response) can tell "backend not
    # running" apart from "a real bug in this route."
    app.logger.error("Unhandled error: %s", traceback.format_exc())
    return jsonify({"error": str(err), "type": type(err).__name__}), 500


@app.route("/api/incidents")
def api_incidents():
    entries = incidents.list_incident_summaries()
    return jsonify({"incidents": entries, "generated_at": time.time()})


@app.route("/api/incidents/<short_id>")
def api_incident_detail(short_id):
    try:
        data = incidents.get_incident_detail(short_id)
    except KeyError as e:
        return jsonify({"error": str(e)}), 404
    return jsonify(data)


@app.route("/api/custody/<short_id>")
def api_custody(short_id):
    try:
        status = incidents.get_custody_status(short_id)
    except KeyError as e:
        return jsonify({"error": str(e)}), 404
    return jsonify(status)


@app.route("/api/stats")
def api_stats():
    entries = incidents.list_incident_summaries()
    held_out = [e for e in entries if e["held_out"]]
    training = [e for e in entries if not e["held_out"]]
    total_nodes = sum(e["node_counts"]["total"] for e in entries)
    total_edges = sum(e["edge_count"] for e in entries)
    resolved = sum(e["resolution_path_mix"]["deterministic"] + e["resolution_path_mix"]["rag_fallback"] for e in entries)
    unresolved = sum(e["node_counts"]["api_action_unresolved"] for e in entries)
    total_flagged = resolved + unresolved
    tech_set = set()
    for e in entries:
        tech_set.update(e["techniques"])
    tier_counts = {"full": 0, "contained": 0, "recon": 0}
    for e in entries:
        if e.get("tier") in tier_counts:
            tier_counts[e["tier"]] += 1

    # Full-graph structural cross-check, read live via torch.load(graph.pt)
    # -- a DIFFERENT scope than the incident-scoped sums above (the full
    # graph covers every node Phase 3 ever built, not just these 12
    # incidents' subset), reported as its own sub-object rather than
    # blended into the incident-scoped totals so the two scopes are never
    # silently conflated.
    graph_stats = None
    graph_error = None
    try:
        g = sources.load_graph()
        graph_stats = {
            "node_counts": {nt: g[nt].x.shape[0] for nt in ("iam_principal", "session", "ec2_instance", "s3_bucket", "api_action")},
            "forward_edge_types": [
                {"src": s, "relation": r, "dst": d, "count": g[(s, r, d)].edge_index.shape[1]}
                for (s, r, d) in g.edge_types if not r.startswith("rev_")
            ],
        }
        graph_stats["total_nodes"] = sum(graph_stats["node_counts"].values())
        graph_stats["total_forward_edges"] = sum(e["count"] for e in graph_stats["forward_edge_types"])
    except Exception as e:  # noqa: BLE001 -- report, don't crash /api/stats over a secondary field
        graph_error = str(e)

    custody = sources.verify_custody_chain()

    return jsonify({
        "generated_at": time.time(),
        "total_incidents": len(entries),
        "training_count": len(training),
        "held_out_count": len(held_out),
        "tier_counts": tier_counts,
        "technique_count": len(tech_set),
        "techniques_of_five": f"{len(tech_set)}/5",
        "total_nodes_scoped": total_nodes,
        "total_edges_scoped": total_edges,
        "resolved": resolved,
        "unresolved": unresolved,
        "total_flagged": total_flagged,
        "resolution_rate_pct": round(100 * resolved / total_flagged) if total_flagged else 0,
        "custody_chain_ok": custody.ok,
        "custody_entries_checked": custody.entries_checked,
        "full_graph": graph_stats,
        "full_graph_error": graph_error,
    })


@app.route("/api/health")
def api_health():
    return jsonify({"ok": True, "time": time.time()})


DASHBOARD_PORT = 8000


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def page_visit(path):
    if path == "api" or path.startswith("api/"):
        abort(404)
    host = request.host.rsplit(":", 1)[0]
    return redirect(f"http://{host}:{DASHBOARD_PORT}/#/dashboard", code=302)


REPO_ROOT = Path(sources.REPO_ROOT)
RUNNER = REPO_ROOT / "run_pipeline.py"
RUNS_DIR = REPO_ROOT / "runs"
SSE_KEEPALIVE_SECONDS = 15

_demo_cond = threading.Condition()
_demo = {"run_id": 0, "running": False, "short_id": None, "events": [],
         "started_at": None, "finished_at": None, "exit_code": None}


def _held_out_short_ids():
    return sorted({p[:8] for p in sources.held_out_pass_id_set()})


def _demo_snapshot():
    return {k: _demo[k] for k in ("run_id", "running", "short_id", "started_at", "finished_at", "exit_code")} | {
        "event_count": len(_demo["events"]), "held_out_incidents": _held_out_short_ids()}


def _pump_runner(proc, run_id):
    for line in proc.stdout:
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            event = {"event": "log", "line": line}
        with _demo_cond:
            if _demo["run_id"] == run_id:
                _demo["events"].append(event)
                _demo_cond.notify_all()
    code = proc.wait()
    with _demo_cond:
        if _demo["run_id"] == run_id:
            _demo["events"].append({"event": "exit", "exit_code": code})
            _demo.update(running=False, finished_at=time.time(), exit_code=code)
            _demo_cond.notify_all()


@app.route("/api/demo/run/<short_id>", methods=["POST"])
def api_demo_run(short_id):
    if short_id not in _held_out_short_ids():
        return jsonify({"error": f"{short_id!r} is not a held-out incident; live runs are limited to "
                                 f"{_held_out_short_ids()}"}), 400
    with _demo_cond:
        if _demo["running"]:
            return jsonify({"error": f"a pipeline run for {_demo['short_id']} is already in progress",
                            **_demo_snapshot()}), 409
        _demo.update(run_id=_demo["run_id"] + 1, running=True, short_id=short_id, events=[],
                     started_at=time.time(), finished_at=None, exit_code=None)
        run_id = _demo["run_id"]
    # Fixed argv: --allow-paid is never passed from here, whatever the request contains,
    # and an inherited FORENSIQ_ALLOW_PAID is stripped so paid LLM calls stay blocked.
    env = {k: v for k, v in os.environ.items() if k not in ("FORENSIQ_ALLOW_PAID", "FORENSIQ_ROOT")}
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        proc = subprocess.Popen([sys.executable, str(RUNNER), short_id, "--json-events"],
                                cwd=str(REPO_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding="utf-8", errors="replace", bufsize=1)
    except OSError as e:
        with _demo_cond:
            _demo.update(running=False, finished_at=time.time(), exit_code=-1)
            _demo["events"].append({"event": "exit", "exit_code": -1, "error": str(e)})
            _demo_cond.notify_all()
        return jsonify({"error": f"could not start pipeline: {e}"}), 500
    threading.Thread(target=_pump_runner, args=(proc, run_id), daemon=True).start()
    with _demo_cond:
        return jsonify(_demo_snapshot()), 202


@app.route("/api/demo/status")
def api_demo_status():
    with _demo_cond:
        return jsonify(_demo_snapshot())


@app.route("/api/demo/stream")
def api_demo_stream():
    start = request.headers.get("Last-Event-ID") or request.args.get("from") or 0
    try:
        start = max(0, int(start))
    except ValueError:
        start = 0

    def generate():
        i = start
        with _demo_cond:
            run_id = _demo["run_id"]
        yield f"event: run\ndata: {json.dumps({'run_id': run_id})}\n\n"
        while True:
            with _demo_cond:
                _demo_cond.wait_for(lambda: _demo["run_id"] != run_id or len(_demo["events"]) > i
                                    or not _demo["running"], timeout=SSE_KEEPALIVE_SECONDS)
                superseded = _demo["run_id"] != run_id
                batch = [] if superseded else _demo["events"][i:]
                finished = not _demo["running"]
            if superseded:
                yield "event: end\ndata: {}\n\n"
                return
            for ev in batch:
                i += 1
                yield f"id: {i}\ndata: {json.dumps(ev)}\n\n"
            if finished and i >= len(_demo["events"]):
                yield "event: end\ndata: {}\n\n"
                return
            if not batch:
                yield ": keepalive\n\n"

    return Response(stream_with_context(generate()), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/demo/result/<short_id>")
def api_demo_result(short_id):
    if short_id not in _held_out_short_ids():
        return jsonify({"error": f"{short_id!r} is not a held-out incident"}), 400
    incident_path = RUNS_DIR / short_id / f"incident_{short_id}.json"
    summary_path = RUNS_DIR / short_id / "summary.json"
    if not incident_path.exists() or not summary_path.exists():
        return jsonify({"error": f"no completed live run for {short_id} yet"}), 404
    with open(incident_path, encoding="utf-8") as f:
        data = json.load(f)
    with open(summary_path, encoding="utf-8") as f:
        data["live_run"] = json.load(f)
    return jsonify(data)


if __name__ == "__main__":
    print(f"ForensIQ live API starting on http://localhost:{PORT}")
    print("Endpoints: /api/incidents  /api/incidents/<short_id>  /api/stats  /api/custody/<short_id>  /api/health")
    # threaded=True (Phase 10i): safe now that every guarded read
    # (GroundTruthGuard's builtins.open monkeypatch -- see sources.py) is
    # funneled through exactly one code path, sources.ground_truth_pass_id_by_event(),
    # which is itself serialized by sources._ground_truth_lock. That lock
    # is what actually makes concurrent requests safe -- not the absence
    # of threads -- so it holds regardless of how many worker threads
    # Werkzeug spins up. /api/custody/<short_id> specifically no longer
    # calls into that path at all (incidents.py's _incident_identity() is
    # now a cached, guard-free dict lookup after its one-time, lock-
    # protected population -- see incidents.py), which is what actually
    # unblocks its 12-way dashboard fan-out from being serialized behind
    # the guard. /api/incidents and /api/incidents/<short_id> still call
    # the guarded path on every request (they need real per-request
    # ground-truth filtering, not just identity) and remain fully correct
    # under threading via that same lock.
    app.run(host="127.0.0.1", port=PORT, threaded=True, debug=False)
