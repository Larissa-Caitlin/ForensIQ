"""
ForensIQ end-to-end runner for one saved incident:
ingestion -> graph build -> RL triage -> HGNN (+ MITRE mapping, ordering) -> D3-ready incident JSON.

    venv\\Scripts\\python.exe run_pipeline.py c03bae7d

Runs every stage in a throwaway copy of the pipeline so committed, custody-sealed
artifacts are never overwritten. Stage outputs are deleted from the copy first, so
each one is genuinely regenerated. Paid LLM calls are blocked unless --allow-paid.
Output: runs/<short_id>/
"""
import argparse
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent
PHASES = ["phase1", "phase2", "phase3", "phase4", "phase5", "phase6", "phase7", "phase8", "phase10"]
SKIP_DIRS = {"__pycache__", "ct-logs", "ct-logs-global", "sync-logs", "_cache", "data"}
REGENERATED = [
    "phase2/normalized",
    "phase3/graph/graph.pt",
    "phase7/forensiq_phase7/_stage2_training_triage_decisions.jsonl",
    "phase8/_heldout_hgnn_results.jsonl",
    "phase8/_heldout_rulebased_results.jsonl",
    "phase8/_heldout_true_label.json",
    "phase8/_heldout_setup_state.json",
]


LOCK_PATH = REPO / "runs" / ".pipeline.lock"
JSON_EVENTS = False


class PaidCallBlocked(BaseException):
    pass


def emit(event, human=None, **fields):
    if JSON_EVENTS:
        print(json.dumps({"event": event, **fields}), flush=True)
    elif human is not None:
        print(human, flush=True)


def acquire_lock():
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    fh = open(LOCK_PATH, "a+")
    try:
        if os.name == "nt":
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return None
    return fh


def _ignore(_dir, names):
    return [n for n in names if n in SKIP_DIRS or n.endswith((".png", ".log"))]


def resolve_incident(arg):
    held_out = json.loads((REPO / "phase4/held_out_incidents.json").read_text(encoding="utf-8"))["held_out"]
    matches = [e["pass_id"] for e in held_out if e["pass_id"].startswith(arg)]
    if len(matches) != 1:
        ids = ", ".join(e["pass_id"][:8] for e in held_out)
        sys.exit(f"'{arg}' is not a held-out incident. The HGNN stage evaluates the held-out set only: {ids}")
    return matches[0]


def stage_hgnn(counts_path):
    root = Path(os.environ["FORENSIQ_ROOT"])
    sys.path.insert(0, str(root / "phase6"))
    import rag_fallback as rf

    counts = {"llm_calls": 0, "rag_lookups": 0, "rag_cache_hits": 0}
    allow = os.environ.get("FORENSIQ_ALLOW_PAID") == "1"
    real_cli, real_classify = rf._call_claude_cli, rf.classify_via_rag_detailed

    def cli(*a, **kw):
        counts["llm_calls"] += 1
        if not allow:
            raise PaidCallBlocked("RAG cache miss would require a paid LLM call; rerun with --allow-paid to permit it")
        return real_cli(*a, **kw)

    def classify(*a, **kw):
        d = real_classify(*a, **kw)
        counts["rag_lookups"] += 1
        counts["rag_cache_hits"] += bool(d.get("from_cache"))
        return d

    rf._call_claude_cli, rf.classify_via_rag_detailed = cli, classify
    try:
        runpy.run_path(str(root / "phase8/run_heldout_hgnn_and_rulebased.py"), run_name="__main__")
    finally:
        Path(counts_path).write_text(json.dumps(counts), encoding="utf-8")


def stage_export(short_id, out_path):
    sys.path.insert(0, str(Path(os.environ["FORENSIQ_ROOT"]) / "phase10/api"))
    import incidents
    detail = incidents.get_incident_detail(short_id)
    Path(out_path).write_text(json.dumps(detail, indent=2), encoding="utf-8")


def run_stage(name, cmd, env, cwd, log_dir):
    emit("stage_start", stage=name)
    t = time.perf_counter()
    with open(log_dir / f"{name}.log", "w", encoding="utf-8") as log:
        rc = subprocess.run(cmd, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
    secs = round(time.perf_counter() - t, 2)
    if rc != 0:
        tail = (log_dir / f"{name}.log").read_text(encoding="utf-8", errors="replace").splitlines()[-15:]
        emit("stage_failed", f"  {name:<10} {secs:6.1f}s  FAILED (exit {rc})\n" + "\n".join("    " + l for l in tail),
             stage=name, seconds=secs, exit_code=rc, log_tail=tail)
        sys.exit(f"Stage '{name}' failed; full log: {log_dir / (name + '.log')}")
    emit("stage_done", f"  {name:<10} {secs:6.1f}s  ok", stage=name, seconds=secs)
    return secs


def main():
    global JSON_EVENTS
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("incident", help="held-out incident short id or full pass_id, e.g. c03bae7d")
    ap.add_argument("--allow-paid", action="store_true", help="permit paid LLM calls on RAG cache misses")
    ap.add_argument("--keep-workdir", action="store_true")
    ap.add_argument("--json-events", action="store_true", help="emit one JSON progress event per line")
    args = ap.parse_args()
    JSON_EVENTS = args.json_events

    pass_id = resolve_incident(args.incident)
    short_id = pass_id[:8]
    lock = acquire_lock()
    if lock is None:
        emit("busy", "Another pipeline run is already in progress; try again when it finishes.")
        sys.exit(3)

    out_dir = REPO / "runs" / short_id
    log_dir = out_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    incident_json = out_dir / f"incident_{short_id}.json"
    summary_json = out_dir / "summary.json"
    for stale in (incident_json, summary_json):
        stale.unlink(missing_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f"forensiq_{short_id}_"))
    py = sys.executable
    me = str(Path(__file__).resolve())

    emit("run_start", f"ForensIQ pipeline -- incident {pass_id}", pass_id=pass_id, short_id=short_id)
    t0 = time.perf_counter()
    try:
        emit("stage_start", stage="workspace")
        t = time.perf_counter()
        for p in PHASES:
            shutil.copytree(REPO / p, work / p, ignore=_ignore)
        for rel in REGENERATED:
            target = work / rel
            if target.is_dir():
                shutil.rmtree(target)
            elif target.exists():
                target.unlink()
        secs = round(time.perf_counter() - t, 2)
        emit("stage_done", f"  {'workspace':<10} {secs:6.1f}s  ok", stage="workspace", seconds=secs)

        env = {k: v for k, v in os.environ.items() if k != "FORENSIQ_ALLOW_PAID"}
        env.update(FORENSIQ_ROOT=str(work), PYTHONIOENCODING="utf-8", PYTHONHASHSEED="0")
        if args.allow_paid:
            env["FORENSIQ_ALLOW_PAID"] = "1"
        counts_path = work / "_llm_counts.json"
        timings = {
            "workspace": secs,
            "ingest": run_stage("ingest", [py, "phase2/normalize.py",
                                           "--input-dir", "phase1/ct-logs-final",
                                           "--manifest", "phase1/campaign-manifest.jsonl",
                                           "--pass-ids", "phase1/ct-logs-final/formal-pass-ids.json",
                                           "--output-dir", "phase2/normalized"], env, work, log_dir),
            "graph": run_stage("graph", [py, "phase3/build_graph.py"], env, work, log_dir),
            "triage": run_stage("triage", [py, "phase7/forensiq_phase7/build_training_triage_decisions.py"],
                                env, work, log_dir),
            "hgnn": run_stage("hgnn", [py, me, "--_stage-hgnn", str(counts_path)], env, work, log_dir),
        }
        tmp_json = work / "_incident.json"
        timings["export"] = run_stage("export", [py, me, "--_stage-export", short_id, str(tmp_json)],
                                      env, work, log_dir)
        counts = json.loads(counts_path.read_text(encoding="utf-8"))
        shutil.move(str(tmp_json), str(incident_json))
    finally:
        if args.keep_workdir:
            emit("log", f"  workdir kept: {work}", line=f"workdir kept: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)

    total = round(time.perf_counter() - t0, 2)
    detail = json.loads(incident_json.read_text(encoding="utf-8"))
    nodes = detail["api_action_nodes"]
    resolved = [n for n in nodes if n["technique_id"]]
    summary = {
        "pass_id": pass_id,
        "short_id": short_id,
        "finished_at": time.time(),
        "total_seconds": total,
        "stage_seconds": timings,
        "llm": counts,
        "output": str(incident_json.relative_to(REPO)),
        "output_sha256": hashlib.sha256(incident_json.read_bytes()).hexdigest(),
        "timeline_events": len(nodes),
        "technique_resolved": len(resolved),
        "techniques": sorted({n["technique_id"] for n in resolved}),
        "entity_nodes": len(detail["entity_nodes"]),
        "edges": len(detail["context_edges"]),
    }
    summary_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    emit("run_done", "\n".join([
        f"  {'TOTAL':<10} {total:6.1f}s",
        f"  LLM calls: {counts['llm_calls']}  (RAG lookups {counts['rag_lookups']}, cache hits {counts['rag_cache_hits']})",
        f"  {summary['timeline_events']} timeline events, {summary['technique_resolved']} technique-resolved "
        f"{summary['techniques']}, {summary['entity_nodes']} entities, {summary['edges']} edges",
        f"  D3-ready output: {summary['output']}  sha256={summary['output_sha256'][:16]}",
    ]), summary=summary)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--_stage-hgnn":
        try:
            stage_hgnn(sys.argv[2])
        except PaidCallBlocked as e:
            sys.exit(f"ABORTED: {e}")
    elif len(sys.argv) > 1 and sys.argv[1] == "--_stage-export":
        stage_export(sys.argv[2], sys.argv[3])
    else:
        main()
