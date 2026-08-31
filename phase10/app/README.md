# ForensIQ — Frontend (Phase 10h)

Landing page, incident dashboard, MITRE coverage heatmap, per-incident
reconstructed attack-graph timeline, and a printable reconstruction report.
12 incidents (7 training + 5 held-out), real Phase 6/7/8 pipeline output
only (no synthetic data).

## Run it (two pieces)

This app now reads its data **live** from `phase10/api` (a small local
Flask backend) instead of static JSON snapshots. Both pieces need to be
running:

```
# Terminal 1 -- the live API (reads real pipeline artifacts fresh on every request)
D:\forensiq\venv\Scripts\python.exe D:\forensiq\phase10\api\server.py
# -> serves http://localhost:5001

# Terminal 2 -- this frontend (plain static file server, no build step)
cd D:\forensiq\phase10\app
python -m http.server 8000
# -> serves http://localhost:8000
```

Then open **http://localhost:8000/index.html** in a browser (lands on the
homepage; `#/dashboard` is the incident dashboard).

If the API isn't running, the app shows a clear "Can't reach the live API"
screen with the exact command to start it and a Retry button — it does not
fail silently or render a blank page. See `phase10/api/README.md` for the
API's endpoints, scope, and measured response times.

Browsers block `fetch()` of local files from a plain `file://` double-click
(no CORS headers on the local filesystem) — Chrome/Edge need the
static-server route above; Firefox is more permissive of same-directory
`file://` fetches but the API call still needs its own server regardless.

## Structure

```
app/
  index.html        -- shell: loads styles.css, D3 (CDN), app.js
  styles.css         -- SOC-console dark design system
  app.js             -- router (landing/dashboard/detail/heatmap/report),
                         live API client (fetchJSON/loadManifest/loadIncident/
                         loadStats/loadCustody), filters, zoom/pan, minimap,
                         playback, hybrid burst-cluster layout, self-test
  data/
    manifest.json         -- LEGACY static export, optional fallback (see below)
    incident_tiers.json   -- LEGACY static export, optional fallback
    <short_id>.json  x12   -- LEGACY static per-incident export, optional fallback
```

## Routes

- `#/` -- landing page (live headline stats, project framing).
- `#/dashboard` (alias `#/list`) -- incident dashboard: summary cards,
  sortable/filterable table, live custody badges, live indicator + 30s poll.
- `#/incident/<short_id>` -- the reconstructed graph for one incident.
- `#/incident/<short_id>/report` -- printable reconstruction report.
- `#/heatmap` -- MITRE technique x resolution-path coverage.

## Legacy static export (optional fallback, not required)

`extract_multi_incident_data.py`, `extract_heldout_incident_data.py`, and
`build_manifest.py` (one directory up) still work exactly as before and
regenerate the files in `data/`. They're no longer read by the app by
default -- `phase10/api` is the primary data path now -- but they're kept
intact as a fallback: someone without the venv running, or who wants a
frozen snapshot to hand off for fully offline use, can still generate and
serve these static files. Doing so requires pointing the frontend's
`API_BASE`/`fetchJSON` calls back at `data/*.json` (a small, deliberate code
change, not a config flag) -- these scripts are kept for that scenario, not
wired up as an automatic fallback.

## Self-test (overlap verification)

Append `?selftest=1` (optionally `&expand=all` to force every large burst
cluster open, the worst case) to a `#/incident/<id>` URL. The page computes
its deterministic layout synchronously, then measures real
`getBoundingClientRect()` boxes for every rendered node and writes a
`SELFTEST_RESULT {...}` line to `document.title` and to a (visually hidden)
`#selftest-output` element -- readable via `chrome --headless --dump-dom`
without any timing assumptions. Additional suites: `&test=interactions`,
`&test=labels`, `&test=timeline`; `#/heatmap?selftest=1` and
`#/incident/<id>/report?selftest=1` have their own. See `PHASE10B_STATUS.md`
for the original verification run and results -- all suites were re-run
against the live-API-backed app in Phase 10h with identical results.
