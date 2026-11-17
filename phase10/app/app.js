'use strict';

// ===========================================================================
// Constants
// ===========================================================================
const TECHNIQUE_COLOR = {
  'T1078.004': 'var(--tech-t1078004)',
  'T1580':     'var(--tech-t1580)',
  'T1552.005': 'var(--tech-t1552005)',
  'T1485':     'var(--tech-t1485)',
  'T1136.003': 'var(--tech-t1136003)',
};
const ALL_TECHNIQUES = Object.keys(TECHNIQUE_COLOR);

const ORDERING_SOURCES = ['timestamp', 'burst_unordered', 'delivery_order_tiebreak', 'technique_documented_precedence'];
const HUB_COLOR = {
  timestamp: 'var(--hub-timestamp)',
  burst_unordered: 'var(--hub-burst)',
  delivery_order_tiebreak: 'var(--hub-dot)',
  technique_documented_precedence: 'var(--hub-tdp)',
  chronological: 'var(--no-match)',
};
const HUB_LABEL = {
  timestamp: 'timestamp (unambiguous)',
  burst_unordered: 'burst_unordered (simultaneous cluster)',
  delivery_order_tiebreak: 'delivery_order_tiebreak',
  technique_documented_precedence: 'technique_documented_precedence',
  chronological: 'chronological (timestamp-only, no pipeline ordering)',
};
// Node fill for unresolved (technique_id === null) nodes -- explicitly NOT
// a MITRE technique color, matching the heatmap's no_match row treatment.
const NO_MATCH_COLOR = 'var(--no-match)';

const TIER_LABEL = { full: 'Full', contained: 'Contained', recon: 'Recon' };
// Provenance labeling (item 3): the same three-way distinction spelled
// out in words everywhere resolution_path is shown as text, matching the
// node border treatment (solid/dashed/dotted) already used on the graph.
const RESOLUTION_PATH_LABEL = {
  deterministic: 'deterministic (rule-based)',
  rag_fallback: 'RAG fallback (AI-assisted)',
  unresolved: 'unresolved',
};
// incident_tiers.json is a small, additive, read-only lookup this rework
// introduces: short_id -> Phase 1 campaign incident_type ("full" |
// "contained" | "recon"), joined once from phase1/campaign-manifest.jsonl's
// real pass_start events against the app's own manifest.json pass_ids. Not
// pipeline output, not a graph.pt-derived field -- purely a frontend
// display convenience the app previously had no access to (manifest.json
// itself has no tier field).
const ALL_TIERS = ['full', 'contained', 'recon'];

const NODE_TYPES = ['api_action', 'iam_principal', 'session', 's3_bucket', 'ec2_instance'];
const SYMBOL_BY_TYPE = {
  api_action: d3.symbolCircle,
  iam_principal: d3.symbolSquare,
  session: d3.symbolTriangle,
  s3_bucket: d3.symbolDiamond,
  ec2_instance: d3.symbolStar,
};
const TYPE_LABEL = {
  api_action: 'API action (classified event)',
  iam_principal: 'IAM principal',
  session: 'Session',
  s3_bucket: 'S3 bucket',
  ec2_instance: 'EC2 instance',
};

// Part 1 fix: bursts larger than this collapse into a single badge node
// instead of being force-simulated individually (that's what produced the
// illegible overlapping mass). Tunable -- see PHASE10B_STATUS.md for why 12.
const BURST_COLLAPSE_THRESHOLD = 12;
const API_NODE_RADIUS = 11;      // matches the old forceCollide radius

// Phase 10e fix: real text-label width, measured (not assumed uniform), the
// same "reserve real space" principle Part 1 used for burst-cluster grids --
// now applied to .node-label / .step-label / entity-label text, which the
// original layout only ever positioned relative to their own node, with no
// collision avoidance against ANY other element's label. Matches the exact
// font-size/weight each CSS class uses (styles.css) so measured widths track
// what's actually rendered, not an approximation.
const _measureCanvas = document.createElement('canvas');
const _measureCtx = _measureCanvas.getContext('2d');
const LABEL_FONT_FAMILY = "system-ui, -apple-system, 'Segoe UI', sans-serif";
const NODE_LABEL_FONT = `600 9px ${LABEL_FONT_FAMILY}`;
const STEP_LABEL_FONT = `10px ${LABEL_FONT_FAMILY}`;
function measureTextWidth(text, font) {
  _measureCtx.font = font;
  return _measureCtx.measureText(text || '').width;
}

// Deterministic replacement for Math.random() jitter. The force
// simulation's initial scatter used real Math.random(), which is a genuine
// source of run-to-run non-determinism -- confirmed: the SAME incident at
// the SAME width produced a stray shape-vs-shape overlap in roughly 1 of 8
// headless runs (a razor-thin borderline configuration that random jitter
// occasionally tips into overlap and occasionally doesn't), violating the
// "same input -> same output, always" guarantee Part 1 was built around.
// Hashes the node's own id into a stable pseudo-random value in [0,1) --
// still spreads different nodes apart from each other, but identically on
// every load.
function seededJitter(id) {
  let h = 2166136261;
  for (let i = 0; i < id.length; i++) { h ^= id.charCodeAt(i); h = Math.imul(h, 16777619); }
  return ((h >>> 0) % 100000) / 100000;
}
const GRID_PADDING = 6;          // deterministic-grid gap between expanded members

// ---- Heatmap rows/columns (Phase 10c) ----
// Rows: the 5 locked techniques + a no_match row for flagged nodes that
// never resolved to any technique (technique_id === null).
const HEATMAP_ROWS = [...ALL_TECHNIQUES, 'no_match'];
// Columns: the 3 possible resolution_path outcomes, renamed to the
// requested labels. A node's raw resolution_path is exactly one of
// 'deterministic' | 'rag_fallback' | 'unresolved' (Phase 6's resolve_
// technique() rule) -- 'unresolved' only ever co-occurs with technique_id
// === null, so the no_match row's count sits entirely in the unresolved
// column and the 4 technique rows' counts sit entirely in the two resolved
// columns. That's the real structure of the pipeline's output, not a bug.
const RESOLUTION_COLUMNS = [
  { key: 'resolved_lookup', raw: 'deterministic', label: 'resolved_lookup' },
  { key: 'resolved_rag', raw: 'rag_fallback', label: 'resolved_rag' },
  { key: 'unresolved', raw: 'unresolved', label: 'unresolved' },
];
const COLUMN_BY_RAW = Object.fromEntries(RESOLUTION_COLUMNS.map(c => [c.raw, c.key]));

function heatmapRowForNode(n) { return n.technique_id || 'no_match'; }
function heatmapColForNode(n) { return COLUMN_BY_RAW[n.resolution_path] || n.resolution_path; }

// Aggregates a flat list of {technique_id, resolution_path} records (the
// `all_flagged_nodes` field of an incident JSON) into a row->col->count
// grid. Pure function of its input -- no fabricated/hardcoded numbers.
function aggregateHeatmapGrid(flaggedNodesLists) {
  const grid = {};
  HEATMAP_ROWS.forEach(row => { grid[row] = {}; RESOLUTION_COLUMNS.forEach(c => { grid[row][c.key] = 0; }); });
  let total = 0;
  flaggedNodesLists.forEach(nodes => {
    nodes.forEach(n => {
      const row = heatmapRowForNode(n), col = heatmapColForNode(n);
      if (grid[row] && grid[row][col] !== undefined) { grid[row][col]++; total++; }
    });
  });
  return { grid, total };
}

// Reused by both the interactive playback (IncidentView) and the static
// reconstruction report -- one real implementation of "group flagged events
// by position, in position order" rather than two.
//
// Phase 10f: groups by `timeline_position`, not `ordering_position`.
// `timeline_position` is a superset axis built in the extraction scripts
// (timeline_merge.py) that covers BOTH resolved nodes (real Phase 6
// ordering_position, unchanged) and unresolved nodes (no real ordering_
// position -- placed chronologically by event_time_utc instead). Every
// resolved node's real `ordering_position`/`ordering_source` stay on the
// node record untouched; `timeline_position`/`timeline_ordering_source` are
// the separate, additional axis this function groups by. A step's
// `ordering_source` here is `timeline_ordering_source`, which is the real
// ordering_source for a pipeline step, or 'chronological' for a step that
// exists only because of chronologically-placed unresolved node(s).
function stepOrderingSource(members) {
  const pipelineMember = members.find(m => m.placement === 'pipeline');
  return pipelineMember ? pipelineMember.ordering_source : 'chronological';
}
function computeStepGroups(apiActionNodes) {
  const positions = [...new Set(apiActionNodes.map(n => n.timeline_position))].sort((a, b) => a - b);
  return positions.map(p => {
    const members = apiActionNodes.filter(n => n.timeline_position === p);
    return {
      position: p,
      ordering_source: stepOrderingSource(members),
      is_pipeline_step: members.some(m => m.placement === 'pipeline'),
      members,
    };
  });
}

// ===========================================================================
// Live data layer -- talks to the phase10/api Flask backend
// (sources.py/incidents.py/server.py), which reads the real pipeline
// artifacts fresh on every request (mtime-cached, not a static snapshot).
// Replaces the old fetch('data/manifest.json') / fetch('data/<id>.json')
// static-export reads. See phase10/api/README.md for how to run it and
// phase10/app/README.md for the fallback if it isn't running.
// ===========================================================================
const API_BASE = '';
// Same-origin: run_dev.py's :8000 server proxies /api/ to the API on :5001.
const API_DISPLAY = API_BASE || `${window.location.origin}/api (proxied to :5001)`;

class ApiUnavailableError extends Error {
  constructor(cause) {
    super(`Can't reach the live API at ${API_DISPLAY}. Is it running? ` +
          `(${'venv\\Scripts\\python.exe phase10\\api\\server.py'})`);
    this.name = 'ApiUnavailableError';
    this.cause = cause;
  }
}

// Real network/connection failure (backend down, wrong port, CORS
// misconfig) is distinguished from "the backend answered but with an
// error" -- the two need different on-screen treatment (retry-the-server
// vs. a real bug in one route) per item 4's "clear can't-reach-live-data
// state, not a blank page."
async function fetchJSON(path) {
  let res;
  try {
    res = await fetch(API_BASE + path);
  } catch (networkErr) {
    throw new ApiUnavailableError(networkErr);
  }
  // Behind the same-origin proxy, "API down" arrives as a proxy-generated 502
  // rather than a fetch() network error -- keep showing the can't-reach state.
  if (res.status === 502 && res.headers.get('X-ForensIQ-Proxy-Error')) {
    throw new ApiUnavailableError(new Error('API proxy: upstream unreachable'));
  }
  if (!res.ok) {
    let body = null;
    try { body = await res.json(); } catch (e) { /* non-JSON error body */ }
    throw new Error(`API ${path} returned ${res.status}` + (body && body.error ? `: ${body.error}` : ''));
  }
  return res.json();
}

const dataCache = {};
let manifestCache = null;

// `force=true` bypasses the in-memory cache -- used by the dashboard's
// poll/refresh so a real backend update (or a pipeline rerun the backend
// itself just picked up) actually shows up instead of serving the first
// page load's snapshot forever.
async function loadManifest(force) {
  if (manifestCache && !force) return manifestCache;
  const data = await fetchJSON('/api/incidents');
  manifestCache = data;
  return manifestCache;
}

async function loadIncident(shortId, force) {
  if (dataCache[shortId] && !force) return dataCache[shortId];
  const data = await fetchJSON('/api/incidents/' + shortId);
  dataCache[shortId] = data;
  return data;
}

async function loadStats() {
  return fetchJSON('/api/stats');
}

async function loadCustody(shortId) {
  return fetchJSON('/api/custody/' + shortId);
}

// ===========================================================================
// Router
// ===========================================================================
function parseHash() {
  const h = location.hash.replace(/^#\/?/, '');
  const parts = h.split('/').filter(Boolean);
  if (parts[0] === 'incident' && parts[1] && parts[2] === 'report') return { view: 'report', shortId: parts[1] };
  if (parts[0] === 'incident' && parts[1] && parts[2] === 'live') return { view: 'incident', shortId: parts[1], live: true };
  if (parts[0] === 'incident' && parts[1]) return { view: 'incident', shortId: parts[1] };
  if (parts[0] === 'heatmap') return { view: 'heatmap' };
  // 'list' kept as an accepted alias so any previously-bookmarked/shared
  // #/list link still resolves -- the dashboard is the same page now.
  if (parts[0] === 'dashboard' || parts[0] === 'list') return { view: 'dashboard' };
  if (parts.length === 0) return { view: 'landing' };
  return { view: 'landing' };
}

async function router() {
  const root = document.getElementById('app');
  const route = parseHash();
  // Leaving a detail page mid-playback must not leave its setInterval (or
  // its document-level Escape-key listener) running against now-detached
  // DOM -- tear both down before the page is replaced.
  if (window.__currentIncidentView) {
    window.__currentIncidentView.stopPlayTimer();
    if (window.__currentIncidentView._escHandler) document.removeEventListener('keydown', window.__currentIncidentView._escHandler);
    if (window.__currentIncidentView._resizeHandler) window.removeEventListener('resize', window.__currentIncidentView._resizeHandler);
    if (window.__currentIncidentView._bannerResizeObserver) window.__currentIncidentView._bannerResizeObserver.disconnect();
    window.__currentIncidentView = null;
  }
  // Dashboard's live-data poll interval likewise must not keep firing
  // (and re-fetching) against a torn-down page after navigating away.
  if (window.__activePagePoller) {
    clearInterval(window.__activePagePoller);
    window.__activePagePoller = null;
  }
  if (window.__activeLiveIndicatorTimer) {
    clearInterval(window.__activeLiveIndicatorTimer);
    window.__activeLiveIndicatorTimer = null;
  }
  if (window.__demoStream) {
    window.__demoStream.close();
    window.__demoStream = null;
  }
  if (window.__demoTimer) {
    clearInterval(window.__demoTimer);
    window.__demoTimer = null;
  }
  // The report page is the one view styled as a light, formal "exhibit"
  // theme (see styles.css) -- toggled on <body> rather than scoped
  // purely to .report-page so the dark app shell can't peek in around a
  // short page's edges. Cleared unconditionally on every navigation so
  // it never leaks onto the dark dashboard/detail/heatmap views.
  document.body.classList.remove('theme-exhibit');
  try {
    if (route.view === 'incident') {
      await renderDetailPage(root, route.shortId, !!route.live);
    } else if (route.view === 'report') {
      await renderReportPage(root, route.shortId);
    } else if (route.view === 'heatmap') {
      await renderHeatmapPage(root);
    } else if (route.view === 'dashboard') {
      await renderDashboardPage(root);
    } else {
      await renderLandingPage(root);
    }
  } catch (err) {
    if (err instanceof ApiUnavailableError) {
      // The clear "can't reach live data" state item 4 asks for --
      // distinct from an actual bug in the app, and distinct across every
      // page (landing/dashboard/detail/heatmap/report all fetch from the
      // same live API now), handled once here rather than duplicated in
      // each render*Page function.
      renderApiUnavailable(root, err, () => router());
    } else {
      root.innerHTML = `<div style="padding:40px;font-family:var(--font-ui,system-ui);max-width:640px;color:var(--ink,#e7ebf0);">
        <h2>Something went wrong</h2>
        <p style="color:#e3564d;">${err.message}</p>
        <p style="color:var(--ink-muted,#8a94a1);font-size:13px;">If this is a "failed to fetch" error, this app needs to be served over HTTP,
        not opened directly as a file:// URL (browsers block fetch() of local JSON from file://). See README.md in this
        folder for the one-line command to serve it.</p>
        <p><a href="#/dashboard">&larr; Back to dashboard</a></p>
      </div>`;
    }
    console.error(err);
  }
  maybeRunSelftest();
}

window.addEventListener('hashchange', router);

// ===========================================================================
// Shared nav + stat helpers
// ===========================================================================
function siteNav(active) {
  const link = (href, label, key) => `<a href="${href}" class="${active === key ? 'active' : ''}">${label}</a>`;
  return `
    <nav class="site-nav">
      <a href="#/" class="brand"><span class="mark">${iconGraph()}</span>ForensIQ</a>
      <div class="links">
        ${link('#/dashboard', 'Dashboard', 'dashboard')}
        ${link('#/heatmap', 'MITRE Coverage', 'heatmap')}
      </div>
    </nav>
  `;
}

function relativeTime(epochSeconds) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - epochSeconds));
  if (s < 5) return 'just now';
  if (s < 60) return `${s}s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m}m ago`;
  return `${Math.round(m / 60)}h ago`;
}

// Pulsing-dot "this is live data, not a static export" indicator + manual
// refresh -- the dashboard's own 30s poll (see renderDashboardPage) keeps
// `lastFetchedAt` current; this just renders whatever that value is right
// now plus a ticking "Xs ago" label, updated independently every second so
// the label doesn't visibly go stale between polls.
function liveIndicator(lastFetchedAt, onRefresh) {
  const el = document.createElement('div');
  el.className = 'live-indicator';
  el.innerHTML = `
    <span class="live-dot" title="Backed by phase10/api -- live, not a static export"></span>
    <span class="live-label">Live<span class="live-updated" id="live-updated-label"></span></span>
    <button class="live-refresh-btn" id="live-refresh-btn" title="Refresh now">&#8635;</button>
  `;
  const updatedLabel = el.querySelector('#live-updated-label');
  const tick = () => { updatedLabel.textContent = ' · updated ' + relativeTime(lastFetchedAt.value); };
  tick();
  const tickTimer = setInterval(tick, 1000);
  el.querySelector('#live-refresh-btn').addEventListener('click', async (ev) => {
    const btn = ev.currentTarget;
    btn.classList.add('spinning');
    await onRefresh();
    btn.classList.remove('spinning');
  });
  el._tickTimer = tickTimer;
  return el;
}

// Pure function of the live GET /api/incidents response -- the
// dashboard's stat cards are computed from this on every load and every
// 30s poll, so they can never drift from what the backend actually
// reports. (The landing page uses GET /api/stats directly instead, since
// that endpoint already bundles the live custody-chain check this
// function doesn't have access to.)
function computeDatasetStats(incidents) {
  const heldOut = incidents.filter(i => i.held_out);
  const training = incidents.filter(i => !i.held_out);
  const totalNodes = incidents.reduce((s, i) => s + i.node_counts.total, 0);
  const totalEdges = incidents.reduce((s, i) => s + i.edge_count, 0);
  const techSet = new Set();
  incidents.forEach(i => i.techniques.forEach(t => techSet.add(t)));
  const resolved = incidents.reduce((s, i) => s + (i.resolution_path_mix.deterministic || 0) + (i.resolution_path_mix.rag_fallback || 0), 0);
  const unresolved = incidents.reduce((s, i) => s + (i.node_counts.api_action_unresolved || 0), 0);
  const totalFlagged = resolved + unresolved;
  return {
    total: incidents.length, heldOutCount: heldOut.length, trainingCount: training.length,
    totalNodes, totalEdges, techniqueCount: techSet.size, techniquesOfFive: `${techSet.size}/${ALL_TECHNIQUES.length}`,
    resolved, unresolved, totalFlagged,
    resolutionRatePct: totalFlagged ? Math.round(100 * resolved / totalFlagged) : 0,
  };
}

// Distinct "can't reach live data" state (item 4's kill-the-backend
// check) -- rendered instead of the page's normal content, not layered
// under the generic router-level error box, so it reads as "the backend
// isn't running" rather than "this app is broken." `onRetry` re-attempts
// the same page render.
function renderApiUnavailable(root, err, onRetry) {
  const isApiError = err instanceof ApiUnavailableError;
  root.innerHTML = `
    <div class="api-unavailable">
      ${siteNav(null)}
      <div class="api-unavailable-body">
        <div class="api-unavailable-icon">&#8942;&#9888;&#8942;</div>
        <h2>${isApiError ? "Can't reach the live API" : 'Something went wrong loading live data'}</h2>
        <p>${isApiError
          ? `No response from <code>${API_DISPLAY}</code>. The dashboard reads live from
             <code>phase10/api/server.py</code> -- start it and retry:`
          : err.message}</p>
        ${isApiError ? `<pre class="api-unavailable-cmd">venv\\Scripts\\python.exe phase10\\api\\server.py</pre>` : ''}
        <button class="btn btn-primary" id="api-retry-btn">Retry</button>
      </div>
    </div>
  `;
  document.getElementById('api-retry-btn').onclick = onRetry;
}

// ===========================================================================
// Landing page (#/) -- a cover page, not a pitch. Framed around what this
// tool can defensibly claim for a legal/compliance audience: a
// methodology statement (what it guarantees and why that matters
// evidentially), an explicit scope/limitations statement (what it does
// NOT claim), and live evidentiary-coverage figures -- not a marketing
// splash.
// ===========================================================================
async function renderLandingPage(root) {
  root.innerHTML = `<div class="loading-view"><div class="spinner"></div><div class="loading-label">Loading evidentiary summary&hellip;</div></div>`;
  const [manifest, stats] = await Promise.all([loadManifest(), loadStats()]);
  const previewIncident = manifest.incidents.find(i => i.short_id === '3abf44d8') || manifest.incidents[0];
  const custodyOk = stats.custody_chain_ok;

  root.innerHTML = `
    <div class="landing-page">
      ${siteNav('landing')}
      <div class="landing-hero">
        <div>
          <div class="eyebrow">Cloud forensics &middot; evidentiary attack reconstruction</div>
          <h1>A reconstructed, technique-labeled attack timeline with a continuously verifiable chain of custody.</h1>
          <p class="tagline">ForensIQ orders flagged CloudTrail events into a causal timeline, aligns each resolved
          event to a MITRE ATT&amp;CK technique, and seals every processing stage's real output into a
          hash-chained, Ed25519-signed ledger. The methodology and its stated limitations are below —
          read those before the dashboard, not after.</p>
          <div class="cta-row">
            <a href="#/dashboard" class="btn btn-primary">Open dashboard &rarr;</a>
            <a href="#/heatmap" class="btn btn-secondary">MITRE coverage heatmap</a>
          </div>
        </div>
        <div>
          <div class="landing-stats">
            <div class="landing-stat"><div class="num">${stats.total_incidents}</div><div class="lbl">Incidents processed</div></div>
            <div class="landing-stat"><div class="num">${stats.held_out_count}<span class="unit">/ ${stats.total_incidents}</span></div><div class="lbl">Independent (held-out) evaluation</div></div>
            <div class="landing-stat">
              <div class="num" style="color:${custodyOk ? 'var(--ok)' : 'var(--danger)'}">${stats.custody_entries_checked}/${stats.custody_entries_checked}</div>
              <div class="lbl">Custody-chain entries verified</div>
            </div>
            <div class="landing-stat"><div class="num">${stats.techniques_of_five}</div><div class="lbl">MITRE techniques covered</div></div>
            <div class="landing-stat"><div class="num">${stats.resolution_rate_pct}<span class="unit">%</span></div><div class="lbl">Flagged events technique-resolved</div></div>
            <div class="landing-stat"><div class="num">${(stats.total_flagged - stats.resolved).toLocaleString()}</div><div class="lbl">Unresolved (chronological only)</div></div>
          </div>
          <div class="landing-preview-wrap">
            <div class="cap">Sample reconstructed timeline &middot; incident ${previewIncident.short_id}</div>
            <div id="landing-mini-timeline"></div>
          </div>
        </div>
      </div>

      <div class="landing-section">
        <h2>Methodology — what this tool guarantees</h2>
        <div class="landing-pillars">
          <div class="pillar-card">
            <div class="pillar-icon">${iconGraph()}</div>
            <h3>Causal reconstruction</h3>
            <p>Flagged events are ordered into a step-by-step timeline via named, real signals — timestamp,
            burst clustering, CloudTrail delivery order, and documented technique precedence — never an
            unexplained sort.</p>
            <div class="pillar-why"><b>Why it matters evidentially:</b> a sequence a reviewer can attribute to a
            specific, named mechanism per step, not a black-box ordering.</div>
          </div>
          <div class="pillar-card">
            <div class="pillar-icon">${iconShield()}</div>
            <h3>Real, not simulated, logs</h3>
            <p>Validated against genuine AWS CloudTrail output from Stratus Red Team attack emulation — no
            synthetic event data anywhere in the pipeline.</p>
            <div class="pillar-why"><b>Why it matters evidentially:</b> findings describe how the system behaves
            against real cloud-provider log output, not a simplified simulation.</div>
          </div>
          <div class="pillar-card">
            <div class="pillar-icon">${iconTarget()}</div>
            <h3>MITRE ATT&amp;CK alignment</h3>
            <p>Every resolved event carries a technique ID, a confidence score, and a labeled resolution path
            (deterministic lookup or RAG fallback) — never an unlabeled free-text guess.</p>
            <div class="pillar-why"><b>Why it matters evidentially:</b> a named, external taxonomy a reviewer can
            independently check the assignment against — and the resolution path tells you how much to trust
            each individual assignment (see Scope &amp; Limitations).</div>
          </div>
          <div class="pillar-card">
            <div class="pillar-icon">${iconLock()}</div>
            <h3>Continuous chain of custody</h3>
            <p>Every pipeline stage's real output is sealed into one hash-chained, Ed25519-signed ledger —
            independently re-verifiable on demand, not a static "sealed" claim.</p>
            <div class="pillar-why"><b>Why it matters evidentially:</b> tampering with any stage's recorded
            output breaks the chain from that point forward, and the check can be re-run by anyone with the
            ledger and the public key — not taken on trust.</div>
          </div>
        </div>
      </div>

      <div class="landing-section">
        <h2>Scope &amp; limitations — what this tool does <em>not</em> claim</h2>
        <div class="limitations-panel">
          <h2><span class="mark">&#9888;</span> Stated plainly, not buried in a footnote</h2>
          <ul class="limitations-list">
            <li><strong>RAG-fallback technique assignments are probabilistic, not deterministic.</strong> When the
            rule-based lookup can't resolve an event, an LLM-assisted retrieval step proposes a technique instead.
            These carry a confidence score and are visually distinguished throughout this app (dashed border /
            "AI-assisted" tag) — they should be reviewed, not treated as equivalent to a deterministic match.</li>
            <li><strong>Recall is not 100%.</strong> ${stats.resolution_rate_pct}% of flagged events across this
            dataset resolve to a specific technique (${stats.resolved.toLocaleString()} of
            ${stats.total_flagged.toLocaleString()}); the remaining
            ${(stats.total_flagged - stats.resolved).toLocaleString()} are placed chronologically but not
            attributed to any technique. Absence of a technique label is not evidence of absence of malicious
            activity.</li>
            <li><strong>This view covers ${stats.total_incidents} incidents, a curated subset of a larger
            processed campaign</strong> (${stats.tier_counts.full} full / ${stats.tier_counts.contained} contained
            / ${stats.tier_counts.recon} recon in this subset) — selected for diversity of technique and
            ordering-mechanism coverage, not a random or complete sample. See the dashboard for the exact
            per-incident breakdown.</li>
            <li><strong>Held-out and training incidents are not interchangeable evidence.</strong> The
            ${stats.held_out_count} held-out incidents were never used to build or tune this pipeline and are the
            genuine test of generalization; training incidents demonstrate the pipeline's behavior on data it was
            developed against, which is a weaker claim.</li>
            <li><strong>Causal ordering applies only to resolved events.</strong> Unresolved events are placed by
            raw timestamp alongside the reconstructed timeline for context, but that placement is chronological
            only — it is not a claim of causal sequencing the way a resolved event's ordering step is.</li>
          </ul>
        </div>
      </div>

      <p class="landing-note" style="max-width:1176px;margin-left:32px;">Every figure above is fetched live from
      <code>GET /api/stats</code> at page load — including the custody-chain check, which re-runs the real
      Ed25519 + hash-chain verification against the ledger on disk, not a cached prior result. Nothing on this
      page is hardcoded copy.</p>
    </div>
  `;
  renderMiniTimeline(document.getElementById('landing-mini-timeline'), previewIncident);
}

function iconGraph() { return `<svg width="20" height="20" viewBox="0 0 20 20" fill="none"><circle cx="4" cy="16" r="2" stroke="currentColor" stroke-width="1.5"/><circle cx="10" cy="6" r="2" stroke="currentColor" stroke-width="1.5"/><circle cx="16" cy="14" r="2" stroke="currentColor" stroke-width="1.5"/><path d="M5.6 14.6L8.6 7.8M11.6 7.2L14.6 12.4" stroke="currentColor" stroke-width="1.5"/></svg>`; }
function iconShield() { return `<svg width="20" height="20" viewBox="0 0 20 20" fill="none"><path d="M10 2l7 2.5v5c0 5-3 7.5-7 8.5-4-1-7-3.5-7-8.5v-5L10 2z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M7 10l2 2 4-4.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>`; }
function iconTarget() { return `<svg width="20" height="20" viewBox="0 0 20 20" fill="none"><circle cx="10" cy="10" r="7.5" stroke="currentColor" stroke-width="1.5"/><circle cx="10" cy="10" r="4" stroke="currentColor" stroke-width="1.5"/><circle cx="10" cy="10" r="1" fill="currentColor"/></svg>`; }
function iconLock() { return `<svg width="20" height="20" viewBox="0 0 20 20" fill="none"><rect x="4" y="9" width="12" height="8" rx="1.5" stroke="currentColor" stroke-width="1.5"/><path d="M6.5 9V6.5a3.5 3.5 0 017 0V9" stroke="currentColor" stroke-width="1.5"/></svg>`; }
function iconWarn() { return `<svg width="18" height="18" viewBox="0 0 20 20" fill="none"><path d="M10 3l8.5 14.5H1.5L10 3z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M10 8v4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><circle cx="10" cy="14.5" r="0.9" fill="currentColor"/></svg>`; }

// Small, static (non-interactive) SVG built from one real incident's own
// step sequence -- a preview, not the full force-simulated graph. Pure
// decoration derived from real data (ordering_sources per step, positioned
// evenly), not a fabricated mockup.
function renderMiniTimeline(container, incident) {
  const n = Math.min(incident.distinct_timeline_steps || 8, 14);
  const w = 520, h = 64, pad = 18;
  const stepX = i => pad + (i * (w - 2 * pad)) / Math.max(1, n - 1);
  const sources = incident.ordering_sources && incident.ordering_sources.length ? incident.ordering_sources : ['timestamp'];
  const dots = Array.from({ length: n }, (_, i) => {
    const src = sources[i % sources.length];
    return `<circle cx="${stepX(i)}" cy="${h / 2}" r="${i === 0 || i === n - 1 ? 5 : 3.4}" fill="${HUB_COLOR[src]}" opacity="0.92"/>`;
  }).join('');
  container.innerHTML = `
    <svg class="landing-mini-timeline" viewBox="0 0 ${w} ${h}" xmlns="http://www.w3.org/2000/svg">
      <line x1="${pad}" y1="${h / 2}" x2="${w - pad}" y2="${h / 2}" stroke="var(--edge-sequence)" stroke-width="1.5" opacity="0.55"/>
      ${dots}
    </svg>
  `;
}

// ===========================================================================
// Dashboard page (#/dashboard, #/list) -- incident list reworked as a real
// operational dashboard: summary cards + a sortable/filterable table
// covering BOTH training and held-out incidents (the old list page
// deliberately excluded held-out; this one surfaces them prominently
// instead, since finding the 5 held-out incidents quickly is a named
// requirement here).
// ===========================================================================
let dashboardState = { sortKey: 'short_id', sortDir: 'asc', tierFilter: 'all', techFilter: 'all', heldOutFilter: 'all', search: '' };
const POLL_INTERVAL_MS = 30000;

async function renderDashboardPage(root) {
  root.innerHTML = `
    <div class="dashboard-page">
      ${siteNav('dashboard')}
      <div class="skeleton-cards">${Array.from({ length: 5 }).map(() => '<div class="skeleton skeleton-card"></div>').join('')}</div>
      <div class="skeleton-table">${Array.from({ length: 6 }).map(() => '<div class="skeleton skeleton-row"></div>').join('')}</div>
    </div>
  `;

  let incidents, sealedById, sealedCount, ledgerStats;
  const lastFetchedAt = { value: Date.now() / 1000 };

  async function fetchAll(force) {
    const [manifest, statsResp] = await Promise.all([loadManifest(force), loadStats()]);
    const rawIncidents = manifest.incidents;
    const custodyResults = await Promise.all(rawIncidents.map(inc => loadCustody(inc.short_id).catch(() => ({ short_id: inc.short_id, verified: false }))));
    sealedById = Object.fromEntries(custodyResults.map(c => [c.short_id, !!c.verified]));
    sealedCount = custodyResults.filter(c => c.verified).length;
    incidents = rawIncidents;
    ledgerStats = statsResp;
    lastFetchedAt.value = Date.now() / 1000;
  }

  await fetchAll(false); // errors propagate to router()'s central ApiUnavailableError handling
  const stats = computeDatasetStats(incidents);

  root.innerHTML = `
    <div class="dashboard-page">
      ${siteNav('dashboard')}
      <div class="page-head">
        <div>
          <h1>Incident dashboard</h1>
          <div class="sub" id="dash-sub">${stats.total} incidents loaded &middot; ${stats.trainingCount} training + ${stats.heldOutCount} held-out
          &middot; <a href="#/heatmap">View MITRE coverage heatmap &rarr;</a></div>
        </div>
        <div id="live-indicator-slot"></div>
      </div>

      <div id="custody-summary-slot"></div>

      <div id="live-demo-slot"></div>

      <div class="stat-cards" id="stat-cards"></div>

      <div class="dash-toolbar">
        <div class="filter-group">
          <label>Tier</label>
          <select id="filter-tier">
            <option value="all">All tiers</option>
            ${ALL_TIERS.map(t => `<option value="${t}" ${dashboardState.tierFilter === t ? 'selected' : ''}>${TIER_LABEL[t]}</option>`).join('')}
          </select>
        </div>
        <div class="filter-group">
          <label>Technique</label>
          <select id="filter-tech">
            <option value="all">All techniques</option>
            ${ALL_TECHNIQUES.map(t => `<option value="${t}" ${dashboardState.techFilter === t ? 'selected' : ''}>${t}</option>`).join('')}
          </select>
        </div>
        <div class="filter-group">
          <label>Set</label>
          <select id="filter-heldout">
            <option value="all" ${dashboardState.heldOutFilter === 'all' ? 'selected' : ''}>Training + held-out</option>
            <option value="held_out" ${dashboardState.heldOutFilter === 'held_out' ? 'selected' : ''}>Held-out only</option>
            <option value="training" ${dashboardState.heldOutFilter === 'training' ? 'selected' : ''}>Training only</option>
          </select>
        </div>
        <input type="text" id="filter-search" placeholder="Search incident / pass ID&hellip;" style="width:220px;" value="${dashboardState.search.replace(/"/g, '&quot;')}">
        <div class="spacer"></div>
        <div class="result-count" id="result-count"></div>
      </div>

      <div class="dash-table-wrap">
        <table class="dash-table">
          <thead>
            <tr>
              <th data-key="short_id">Incident <span class="sort-arrow">&#9662;</span></th>
              <th data-key="tier">Tier <span class="sort-arrow">&#9662;</span></th>
              <th data-key="held_out">Set <span class="sort-arrow">&#9662;</span></th>
              <th>Technique(s)</th>
              <th data-key="events" class="num-cell">Events <span class="sort-arrow">&#9662;</span></th>
              <th data-key="resolution">Resolution <span class="sort-arrow">&#9662;</span></th>
              <th data-key="custody">Custody <span class="sort-arrow">&#9662;</span></th>
            </tr>
          </thead>
          <tbody id="dash-tbody"></tbody>
        </table>
      </div>
    </div>
  `;

  renderStatCards(document.getElementById('stat-cards'), incidents, stats, sealedCount);
  renderCustodySummary(document.getElementById('custody-summary-slot'), ledgerStats);
  renderLiveDemoPanel(document.getElementById('live-demo-slot'), incidents.filter(i => i.held_out));

  // Live indicator + poll (item 2): the dot/timestamp ticks every second
  // off `lastFetchedAt`; `refresh()` (manual button click or the 30s
  // interval below) re-fetches from the live API and re-renders the
  // stat cards + table in place, without disturbing an in-progress
  // filter/sort/search -- and without stealing focus from the search box
  // mid-keystroke.
  const indicatorEl = liveIndicator(lastFetchedAt, refresh);
  document.getElementById('live-indicator-slot').appendChild(indicatorEl);
  window.__activeLiveIndicatorTimer = indicatorEl._tickTimer;

  async function refresh() {
    const searchEl = document.getElementById('filter-search');
    const searchFocused = document.activeElement === searchEl;
    try {
      await fetchAll(true);
    } catch (err) {
      indicatorEl.classList.add('live-offline');
      indicatorEl.title = err.message;
      return;
    }
    if (!document.body.contains(indicatorEl)) return;
    indicatorEl.classList.remove('live-offline');
    indicatorEl.title = '';
    const freshStats = computeDatasetStats(incidents);
    document.getElementById('dash-sub').innerHTML =
      `${freshStats.total} incidents loaded &middot; ${freshStats.trainingCount} training + ${freshStats.heldOutCount} held-out
      &middot; <a href="#/heatmap">View MITRE coverage heatmap &rarr;</a>`;
    renderStatCards(document.getElementById('stat-cards'), incidents, freshStats, sealedCount);
    renderCustodySummary(document.getElementById('custody-summary-slot'), ledgerStats);
    if (!searchFocused) renderDashTable();
  }
  window.__activePagePoller = setInterval(refresh, POLL_INTERVAL_MS);

  const bindFilter = (id, key) => document.getElementById(id).addEventListener('change', (e) => { dashboardState[key] = e.target.value; renderDashTable(); });
  bindFilter('filter-tier', 'tierFilter');
  bindFilter('filter-tech', 'techFilter');
  bindFilter('filter-heldout', 'heldOutFilter');
  document.getElementById('filter-search').addEventListener('input', (e) => { dashboardState.search = e.target.value.trim().toLowerCase(); renderDashTable(); });
  document.querySelectorAll('.dash-table thead th[data-key]').forEach(th => {
    th.addEventListener('click', () => {
      const key = th.getAttribute('data-key');
      if (dashboardState.sortKey === key) dashboardState.sortDir = dashboardState.sortDir === 'asc' ? 'desc' : 'asc';
      else { dashboardState.sortKey = key; dashboardState.sortDir = 'asc'; }
      renderDashTable();
    });
  });

  function renderDashTable() {
    let rows = incidents.map(inc => ({
      ...inc,
      events: inc.node_counts.api_action_total_timeline,
      resolvedCount: inc.resolution_path_mix.deterministic + inc.resolution_path_mix.rag_fallback,
      unresolvedCount: inc.node_counts.api_action_unresolved || 0,
      sealed: !!sealedById[inc.short_id],
    }));
    if (dashboardState.tierFilter !== 'all') rows = rows.filter(r => r.tier === dashboardState.tierFilter);
    if (dashboardState.techFilter !== 'all') rows = rows.filter(r => r.techniques.includes(dashboardState.techFilter));
    if (dashboardState.heldOutFilter === 'held_out') rows = rows.filter(r => r.held_out);
    if (dashboardState.heldOutFilter === 'training') rows = rows.filter(r => !r.held_out);
    if (dashboardState.search) rows = rows.filter(r => r.short_id.includes(dashboardState.search) || r.pass_id.toLowerCase().includes(dashboardState.search));

    const dir = dashboardState.sortDir === 'asc' ? 1 : -1;
    const keyFn = {
      short_id: r => r.short_id, tier: r => r.tier || '', held_out: r => (r.held_out ? 1 : 0),
      events: r => r.events, resolution: r => r.resolvedCount / Math.max(1, r.resolvedCount + r.unresolvedCount),
      custody: r => (r.sealed ? 1 : 0),
    }[dashboardState.sortKey] || (r => r.short_id);
    rows.sort((a, b) => (keyFn(a) > keyFn(b) ? 1 : keyFn(a) < keyFn(b) ? -1 : 0) * dir);

    document.querySelectorAll('.dash-table thead th[data-key]').forEach(th => th.classList.toggle('sorted', th.getAttribute('data-key') === dashboardState.sortKey));
    document.getElementById('result-count').textContent = `${rows.length} of ${incidents.length} incidents`;

    const tbody = document.getElementById('dash-tbody');
    if (!rows.length) {
      tbody.innerHTML = `<tr class="row-empty"><td colspan="7">No incidents match these filters.</td></tr>`;
      return;
    }
    tbody.innerHTML = rows.map(r => {
      const resPct = Math.round(100 * r.resolvedCount / Math.max(1, r.resolvedCount + r.unresolvedCount));
      const techDots = ALL_TECHNIQUES.map(t => `<span class="tech-dot ${r.techniques.includes(t) ? '' : 'absent'}" style="${r.techniques.includes(t) ? `background:${TECHNIQUE_COLOR[t]}` : ''}" title="${t}"></span>`).join('');
      const setBadge = r.held_out
        ? `<span class="status-badge tone-warn"><span class="dot"></span>Held-out</span>`
        : `<span class="status-badge tone-accent"><span class="dot"></span>Training</span>`;
      const custodyBadge = r.sealed
        ? `<span class="status-badge tone-ok"><span class="dot"></span>Verified</span>`
        : `<span class="status-badge tone-danger"><span class="dot"></span>Not verified</span>`;
      const tierBadge = r.tier ? `<span class="tier-badge tier-${r.tier}"><span class="dot"></span>${TIER_LABEL[r.tier]}</span>` : `<span class="status-badge tone-neutral">—</span>`;
      return `
        <tr data-short-id="${r.short_id}" class="${r.held_out ? 'row-held-out' : ''}">
          <td class="id-cell">${r.short_id}<span class="pass-id-full">${r.pass_id}</span></td>
          <td>${tierBadge}</td>
          <td>${setBadge}</td>
          <td><div class="tech-dot-row">${techDots}</div></td>
          <td class="num-cell">${r.events}</td>
          <td><span class="resolution-bar-track"><span class="resolution-bar-fill" style="width:${resPct}%"></span></span><span class="resolution-pct">${resPct}%</span></td>
          <td>${custodyBadge}</td>
        </tr>`;
    }).join('');
    tbody.querySelectorAll('tr[data-short-id]').forEach(tr => {
      tr.onclick = () => { location.hash = '#/incident/' + tr.getAttribute('data-short-id'); };
    });
  }
  renderDashTable();
}

const DEMO_STAGES = [
  { key: 'workspace', label: 'Workspace', sub: 'isolated copy; sealed artifacts untouched' },
  { key: 'ingest', label: 'Ingestion', sub: 'raw CloudTrail logs normalized' },
  { key: 'graph', label: 'Graph build', sub: 'heterogeneous graph, 5 node types' },
  { key: 'triage', label: 'RL triage', sub: 'PPO policy admit / defer / discard' },
  { key: 'hgnn', label: 'HGNN', sub: 'classification + MITRE mapping + ordering' },
  { key: 'export', label: 'D3 export', sub: 'reconstructed timeline for this incident' },
];
let demoSelected = null;

function renderLiveDemoPanel(container, heldOut) {
  if (!heldOut.length) { container.innerHTML = ''; return; }
  const ids = heldOut.map(i => i.short_id).sort();
  if (!ids.includes(demoSelected)) demoSelected = ids.includes('c03bae7d') ? 'c03bae7d' : ids[0];
  const tierOf = Object.fromEntries(heldOut.map(i => [i.short_id, i.tier]));
  container.innerHTML = `
    <section class="live-demo">
      <div class="ld-head">
        <div>
          <h2>Live pipeline run</h2>
          <p>Re-runs the whole pipeline from raw CloudTrail logs for one held-out incident and opens the reconstructed graph it produces. MITRE lookups come from the cache; paid LLM calls are blocked.</p>
        </div>
        <div class="ld-controls">
          <label for="ld-incident">Held-out incident</label>
          <select id="ld-incident">
            ${ids.map(id => `<option value="${id}" ${id === demoSelected ? 'selected' : ''}>${id} &middot; ${TIER_LABEL[tierOf[id]] || ''}</option>`).join('')}
          </select>
          <button class="btn btn-primary" id="ld-run">Run pipeline</button>
        </div>
      </div>
      <ol class="ld-stages" id="ld-stages">
        ${DEMO_STAGES.map(s => `
          <li class="ld-stage" data-stage="${s.key}">
            <span class="ld-mark"></span>
            <span class="ld-label">${s.label}<span class="ld-sub">${s.sub}</span></span>
            <span class="ld-time"></span>
          </li>`).join('')}
      </ol>
      <div class="ld-status" id="ld-status" role="status" aria-live="polite">Pick an incident and run it.</div>
    </section>`;

  const select = container.querySelector('#ld-incident');
  const button = container.querySelector('#ld-run');
  const statusEl = container.querySelector('#ld-status');
  select.addEventListener('change', () => { demoSelected = select.value; });

  function setStage(key, state, seconds) {
    const li = container.querySelector(`.ld-stage[data-stage="${key}"]`);
    if (!li) return;
    li.className = `ld-stage is-${state}`;
    li.querySelector('.ld-time').textContent = seconds != null ? `${seconds.toFixed(1)}s` : '';
  }
  function resetStages() { DEMO_STAGES.forEach(s => setStage(s.key, 'pending')); }
  function setBusy(busy) {
    button.disabled = busy;
    select.disabled = busy;
    button.textContent = busy ? 'Running…' : 'Run pipeline';
  }

  function attach(shortId, startedAt) {
    if (window.__demoStream) window.__demoStream.close();
    if (window.__demoTimer) clearInterval(window.__demoTimer);
    resetStages();
    setBusy(true);
    select.value = shortId;
    let running = null;
    let failed = false;
    const t0 = startedAt ? startedAt * 1000 : Date.now();
    const tick = () => {
      const secs = ((Date.now() - t0) / 1000).toFixed(0);
      statusEl.textContent = running
        ? `Running ${shortId}: ${DEMO_STAGES.find(s => s.key === running).label}… ${secs}s elapsed`
        : `Starting ${shortId}…`;
    };
    tick();
    window.__demoTimer = setInterval(tick, 500);

    const es = new EventSource(API_BASE + '/api/demo/stream');
    window.__demoStream = es;
    const finish = () => {
      es.close();
      window.__demoStream = null;
      clearInterval(window.__demoTimer);
      window.__demoTimer = null;
      setBusy(false);
    };
    es.onmessage = (msg) => {
      const ev = JSON.parse(msg.data);
      if (ev.event === 'stage_start') { running = ev.stage; setStage(ev.stage, 'running'); }
      else if (ev.event === 'stage_done') { setStage(ev.stage, 'done', ev.seconds); }
      else if (ev.event === 'stage_failed') {
        failed = true;
        setStage(ev.stage, 'failed', ev.seconds);
        finish();
        statusEl.innerHTML = `<span class="ld-error">${DEMO_STAGES.find(s => s.key === ev.stage).label} failed (exit ${ev.exit_code}).</span>
          <pre class="ld-log">${(ev.log_tail || []).join('\n').replace(/</g, '&lt;')}</pre>`;
      } else if (ev.event === 'busy') {
        failed = true;
        finish();
        statusEl.innerHTML = '<span class="ld-error">Another pipeline run (started outside the dashboard) is in progress. Try again when it finishes.</span>';
      } else if (ev.event === 'run_done') {
        const s = ev.summary;
        finish();
        statusEl.innerHTML = `<b>Done in ${s.total_seconds.toFixed(1)}s.</b> ${s.timeline_events} events, ${s.technique_resolved} technique-resolved,
          ${s.llm.llm_calls} LLM calls. Opening the reconstructed graph…`;
        setTimeout(() => {
          if (parseHash().view === 'dashboard') location.hash = `#/incident/${shortId}/live`;
        }, 1200);
      } else if (ev.event === 'exit' && ev.exit_code !== 0 && !failed) {
        finish();
        statusEl.innerHTML = `<span class="ld-error">Pipeline exited with code ${ev.exit_code}.</span>`;
      }
    };
    es.addEventListener('end', finish);
  }

  button.addEventListener('click', async () => {
    const shortId = select.value;
    setBusy(true);
    let res, body;
    try {
      res = await fetch(API_BASE + '/api/demo/run/' + shortId, { method: 'POST' });
      body = await res.json();
    } catch (e) {
      setBusy(false);
      statusEl.innerHTML = `<span class="ld-error">Couldn't reach the API to start the run.</span>`;
      return;
    }
    if (res.status === 202) attach(shortId, body.started_at);
    else if (res.status === 409) {
      attach(body.short_id, body.started_at);
      statusEl.textContent = `A run for ${body.short_id} is already in progress; showing its progress.`;
    } else {
      setBusy(false);
      statusEl.innerHTML = `<span class="ld-error">${body.error || 'Could not start the run.'}</span>`;
    }
  });

  fetchJSON('/api/demo/status').then(st => {
    if (st.running && document.body.contains(container)) attach(st.short_id, st.started_at);
  }).catch(() => {});
}

function renderStatCards(container, incidents, stats, sealedCount) {
  const tierCounts = { full: 0, contained: 0, recon: 0 };
  incidents.forEach(i => { if (i.tier && tierCounts[i.tier] !== undefined) tierCounts[i.tier]++; });
  container.innerHTML = `
    <div class="stat-card">
      <div class="num">${stats.total}</div><div class="lbl">Total incidents</div>
      <div class="breakdown"><span>${stats.trainingCount} training</span><span>${stats.heldOutCount} held-out</span></div>
    </div>
    <div class="stat-card">
      <div class="num">${tierCounts.full}/${tierCounts.contained}/${tierCounts.recon}</div><div class="lbl">Full / contained / recon</div>
    </div>
    <div class="stat-card">
      <div class="num">${stats.heldOutCount}</div><div class="lbl">Held-out (headline eval set)</div>
    </div>
    <div class="stat-card">
      <div class="num">${stats.resolutionRatePct}%</div><div class="lbl">Flagged events resolved</div>
      <div class="breakdown"><span>${stats.resolved.toLocaleString()} resolved</span><span>${stats.unresolved.toLocaleString()} unresolved</span></div>
    </div>
    <div class="stat-card">
      <div class="num">${sealedCount}/${incidents.length}</div><div class="lbl">Custody-chain verified (per incident)</div>
    </div>
  `;
}

// Custody promoted from a per-row badge to a headline, persistent element
// (item 2): the whole ledger's live verification state, re-checked on
// every dashboard load and every 30s poll -- not the per-incident
// sealed/unsealed count above, which only asks "does this incident have
// entries in the ledger." This asks "does the WHOLE chain -- every hash
// link and every signature -- still verify, right now."
function renderCustodySummary(container, ledgerStats) {
  if (!ledgerStats) { container.innerHTML = ''; return; }
  const ok = ledgerStats.custody_chain_ok;
  const n = ledgerStats.custody_entries_checked;
  const now = new Date(ledgerStats.generated_at * 1000);
  const ts = now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  container.innerHTML = `
    <div class="custody-summary-bar ${ok ? '' : 'tone-danger'}">
      <span class="cs-icon">${ok ? iconShield() : iconWarn()}</span>
      <span class="cs-headline">${n}/${n} ledger entries verified</span>
      <span class="cs-detail">SHA-256 hash chain + Ed25519 signatures, re-verified live against
      <code>custody_ledger.jsonl</code> on every load</span>
      <span class="cs-spacer"></span>
      <span class="cs-timestamp">last checked ${ts}</span>
    </div>
  `;
}

// ===========================================================================
// Detail page
// ===========================================================================
async function renderDetailPage(root, shortId, live) {
  root.innerHTML = `<div class="detail-page"><div class="loading-view"><div class="spinner"></div><div class="loading-label">Loading incident ${shortId}&hellip;</div></div></div>`;
  const [data, manifest] = await Promise.all([
    live ? fetchJSON('/api/demo/result/' + shortId) : loadIncident(shortId),
    loadManifest(),
  ]);
  const manifestEntry = manifest.incidents.find(i => i.short_id === shortId) || {};

  root.innerHTML = `
    <div class="detail-page">
      <svg id="graph"></svg>
      <div class="canvas-frame"></div>
      <header class="banner">
        <div class="banner-top-row">
          <div>
            <a class="back-link" href="#/dashboard">&larr; Back to dashboard</a>
            <h1>ForensIQ — Reconstructed Attack Graph</h1>
            <div class="sub">Incident <span id="pid-label"></span> &middot; nodes colored by MITRE technique (gray = unresolved) &middot; sequence follows Phase 6 <code>ordering_position</code> where it exists, chronological <code>event_time_utc</code> otherwise
            &middot; <a href="#/incident/${shortId}/report">View reconstruction report &rarr;</a></div>
          </div>
          <div class="banner-right">
            <div id="canvas-controls"></div>
            <span class="training-badge" id="dataset-badge"><span class="dot"></span>Training set — not held-out</span>
          </div>
        </div>
        <div id="evidentiary-summary"></div>
      </header>
      <div id="legend-stack">
        <div id="legend-pinned"></div>
        <div id="legend" class="collapsed"></div>
      </div>
      <div id="presentation-toggle"></div>
      <div id="detail-panel">
        <button class="close-btn" id="detail-close">&times;</button>
        <h3 id="detail-title"></h3>
        <div class="id-line" id="detail-id"></div>
        <dl id="detail-body"></dl>
      </div>
      <div id="playback-bar"></div>
      <pre id="selftest-output"></pre>
    </div>
  `;
  document.getElementById('pid-label').textContent = data.pass_id;
  if (data.held_out) {
    const badge = document.getElementById('dataset-badge');
    badge.classList.add('held-out-badge');
    badge.innerHTML = '<span class="dot"></span>Held-out — Phase 8 Step 3b evaluation set';
  }

  if (data.live_run) {
    const r = data.live_run;
    const when = new Date(r.finished_at * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    const note = document.createElement('div');
    note.className = 'live-run-note';
    note.innerHTML = `<span class="status-badge tone-ok"><span class="dot"></span>Live pipeline run</span>
      <span>Rebuilt from raw CloudTrail logs at ${when} in ${r.total_seconds.toFixed(1)}s &middot;
      ${r.timeline_events} events, ${r.technique_resolved} technique-resolved &middot;
      ${r.llm.llm_calls} LLM calls (${r.llm.rag_cache_hits}/${r.llm.rag_lookups} MITRE lookups from cache) &middot;
      sha256&nbsp;<code>${r.output_sha256.slice(0, 16)}</code></span>`;
    document.getElementById('evidentiary-summary').before(note);
  }

  renderEvidentiarySummary(document.getElementById('evidentiary-summary'), shortId, data, manifestEntry);

  const view = new IncidentView(data);
  view.mount();
  window.__currentIncidentView = view; // for self-test hook
}

// ===========================================================================
// Evidentiary summary block (item 5) -- the "executive summary" a
// reviewer wants before the graph itself: incident identity, tier, set,
// technique/provenance breakdown, ordering mechanism(s) used, and live
// custody status with an on-demand re-verify. Lives inside header.banner
// (see renderDetailPage) so setupChromeOffset() automatically pushes
// #legend-stack/#detail-panel/the canvas frame below it.
// ===========================================================================
function renderEvidentiarySummary(el, shortId, data, manifestEntry) {
  const det = manifestEntry.resolution_path_mix ? manifestEntry.resolution_path_mix.deterministic : data.api_action_nodes.filter(n => n.resolution_path === 'deterministic').length;
  const rag = manifestEntry.resolution_path_mix ? manifestEntry.resolution_path_mix.rag_fallback : data.api_action_nodes.filter(n => n.resolution_path === 'rag_fallback').length;
  const unresolved = manifestEntry.node_counts ? manifestEntry.node_counts.api_action_unresolved : data.api_action_nodes.filter(n => n.resolution_path === 'unresolved').length;
  const techniques = manifestEntry.techniques || [...new Set(data.api_action_nodes.map(n => n.technique_id).filter(Boolean))];
  const orderingSources = manifestEntry.ordering_sources || [];
  const tierLabel = manifestEntry.tier ? TIER_LABEL[manifestEntry.tier] : 'Unknown';

  el.innerHTML = `
    <div class="es-field"><div class="es-label">Incident</div><div class="es-value mono">${shortId}</div></div>
    <div class="es-field"><div class="es-label">Tier</div><div class="es-value">${manifestEntry.tier ? `<span class="tier-badge tier-${manifestEntry.tier}"><span class="dot"></span>${tierLabel}</span>` : '—'}</div></div>
    <div class="es-field"><div class="es-label">Evaluation set</div><div class="es-value">${data.held_out ? '<span class="status-badge tone-warn"><span class="dot"></span>Held-out (independent)</span>' : '<span class="status-badge tone-accent"><span class="dot"></span>Training</span>'}</div></div>
    <div class="es-field"><div class="es-label">MITRE techniques present</div><div class="es-value">${techniques.length ? techniques.join(', ') : 'none resolved'}</div></div>
    <div class="es-field">
      <div class="es-label">Technique provenance</div>
      <div class="es-provenance-row">
        <span class="provenance-tag deterministic">&#9679; ${det} deterministic</span>
        <span class="provenance-tag rag_fallback">&#9679; ${rag} AI-assisted (RAG)</span>
        <span class="provenance-tag unresolved">&#9679; ${unresolved} unresolved</span>
      </div>
    </div>
    <div class="es-field"><div class="es-label">Ordering mechanism(s) used</div><div class="es-value" style="font-size:12px;font-weight:500;">${orderingSources.length ? orderingSources.map(s => s.replace(/_/g, ' ')).join(', ') : '—'}</div></div>
    <div class="es-field" style="grid-column:span 2;">
      <div class="es-label">Custody status</div>
      <div id="es-custody-status" class="es-value" style="font-size:12px;font-weight:500;">Verifying&hellip;</div>
    </div>
  `;

  loadCustody(shortId).then(status => renderCustodyStatusInline(status)).catch(err => {
    document.getElementById('es-custody-status').innerHTML = `<span style="color:var(--danger);">Verification failed: ${err.message}</span>`;
  });

  function renderCustodyStatusInline(status) {
    const box = document.getElementById('es-custody-status');
    if (!box) return; // page navigated away before the fetch resolved
    const okColor = status.chain_ok ? 'var(--ok)' : 'var(--danger)';
    box.innerHTML = `
      <span style="color:${okColor};font-weight:700;">${status.chain_ok ? '&#10003; verified' : '&#10007; FAILED'}</span>
      <span style="color:var(--ink-secondary);">— ${status.incident_stages.length} of this incident's stages,
      part of a ${status.entries_checked}-entry chain</span>
      <button class="btn btn-ghost" id="es-verify-btn" style="padding:3px 10px;font-size:10.5px;margin-left:8px;">Verify now</button>
      <div class="hash-chain-list">
        ${status.incident_stages.map(s => `
          <div class="hash-chain-row">
            <span class="hc-stage">${s.stage_name}</span>
            <span class="hc-hash">${s.chain_hash.slice(0, 8)}&hellip;${s.chain_hash.slice(-4)}</span>
            <span class="hc-verified ${s.verified ? 'yes' : 'no'}">${s.verified ? '&#10003; verified' : '&#10007; failed'}</span>
          </div>`).join('')}
      </div>
    `;
    const btn = document.getElementById('es-verify-btn');
    if (btn) btn.onclick = async () => {
      btn.textContent = 'Verifying…'; btn.disabled = true;
      try {
        const fresh = await loadCustody(shortId);
        renderCustodyStatusInline(fresh);
      } catch (err) {
        box.innerHTML = `<span style="color:var(--danger);">Verification failed: ${err.message}</span>`;
      }
    };
  }
}

// ===========================================================================
// MITRE heatmap page (#/heatmap)
// ===========================================================================
let heatmapDatasetChoice = 'training'; // persists across re-renders in one session

async function renderHeatmapPage(root) {
  root.innerHTML = `<div class="list-page heatmap-page">${siteNav('heatmap')}<div class="loading-view"><div class="spinner"></div><div class="loading-label">Loading incident data&hellip;</div></div></div>`;
  const manifest = await loadManifest();
  const byDataset = { training: [], held_out: [] };
  manifest.incidents.forEach(inc => byDataset[inc.held_out ? 'held_out' : 'training'].push(inc));
  const hasHeldOut = byDataset.held_out.length > 0;
  // ?dataset=held_out lets a headless self-test run select the toggle state
  // directly, without simulating a click.
  const requestedDataset = new URLSearchParams(location.search).get('dataset');
  if (requestedDataset === 'held_out' || requestedDataset === 'training') heatmapDatasetChoice = requestedDataset;
  if (heatmapDatasetChoice === 'held_out' && !hasHeldOut) heatmapDatasetChoice = 'training';

  root.innerHTML = `
    <div class="list-page heatmap-page">
      ${siteNav('heatmap')}
      <header>
        <a class="back-link" href="#/dashboard">&larr; Back to dashboard</a>
        <h1>ForensIQ — MITRE Technique &times; Resolution Path Coverage</h1>
        <div class="sub">Counts of flagged nodes per (technique, resolution_path) combination, aggregated across
        every incident currently loaded for the selected set. Every cell is labeled with its exact count.</div>
      </header>
      <div class="dataset-toggle" id="dataset-toggle"></div>
      <div id="heatmap-container"></div>
      <p class="legend-note" style="max-width:640px;">
        The <code>no_match</code> row (flagged nodes that never resolved to any technique) only ever has counts in
        the <code>unresolved</code> column, and the 4 technique rows only ever have counts in
        <code>resolved_lookup</code>/<code>resolved_rag</code> — per Phase 6's <code>resolve_technique()</code>
        rule, <code>resolution_path = 'unresolved'</code> if and only if <code>technique_id</code> is null. That's
        the real structure of the pipeline's output, not a rendering gap.
      </p>
      <pre id="selftest-output"></pre>
    </div>
  `;

  const toggle = document.getElementById('dataset-toggle');
  const makeBtn = (key, label, count) => {
    const btn = document.createElement('button');
    btn.className = 'dataset-toggle-btn' + (heatmapDatasetChoice === key ? ' active' : '');
    btn.textContent = `${label} (${count} incidents)`;
    btn.disabled = count === 0;
    btn.onclick = () => { heatmapDatasetChoice = key; renderHeatmapPage(root); };
    return btn;
  };
  toggle.appendChild(makeBtn('training', 'Training set', byDataset.training.length));
  toggle.appendChild(makeBtn('held_out', 'Held-out set', byDataset.held_out.length));
  if (!hasHeldOut) {
    const note = document.createElement('span');
    note.className = 'legend-note';
    note.style.marginLeft = '10px';
    note.textContent = '(no held-out JSON present)';
    toggle.appendChild(note);
  }

  const incidents = byDataset[heatmapDatasetChoice];
  document.getElementById('heatmap-container').innerHTML = `<div class="loading-view" style="min-height:220px;"><div class="spinner"></div><div class="loading-label">Aggregating ${incidents.length} incidents&hellip;</div></div>`;
  const incidentData = await Promise.all(incidents.map(inc => loadIncident(inc.short_id)));
  const { grid, total } = aggregateHeatmapGrid(incidentData.map(d => d.all_flagged_nodes));
  window.__lastHeatmapGrid = grid; // for self-test
  window.__lastHeatmapTotal = total;
  window.__lastHeatmapIncidentCount = incidents.length;

  renderHeatmapGrid(document.getElementById('heatmap-container'), grid, total, heatmapDatasetChoice, incidents.length);
}

function renderHeatmapGrid(container, grid, total, datasetLabel, incidentCount) {
  const maxCount = Math.max(1, ...HEATMAP_ROWS.flatMap(row => RESOLUTION_COLUMNS.map(c => grid[row][c.key])));
  const cellColor = (count) => {
    if (count === 0) return 'var(--surface)';
    const t = count / maxCount;
    // light -> accent ramp, interpolated in-line (no extra color library needed)
    const r = Math.round(255 + t * (42 - 255));
    const g = Math.round(255 + t * (120 - 255));
    const b = Math.round(255 + t * (214 - 255));
    return `rgb(${r},${g},${b})`;
  };

  const table = document.createElement('table');
  table.className = 'heatmap-table';
  table.setAttribute('data-total', total);
  table.setAttribute('data-dataset', datasetLabel);
  table.setAttribute('data-incident-count', incidentCount);

  const thead = document.createElement('thead');
  const headRow = document.createElement('tr');
  headRow.innerHTML = '<th>technique \\ resolution_path</th>' + RESOLUTION_COLUMNS.map(c => `<th>${c.label}</th>`).join('') + '<th>row total</th>';
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = document.createElement('tbody');
  const colTotals = {}; RESOLUTION_COLUMNS.forEach(c => { colTotals[c.key] = 0; });
  HEATMAP_ROWS.forEach(row => {
    const tr = document.createElement('tr');
    const rowLabel = document.createElement('th');
    rowLabel.className = 'heatmap-row-label';
    if (row !== 'no_match') rowLabel.innerHTML = `<span class="swatch" style="background:${TECHNIQUE_COLOR[row]}"></span>${row}`;
    else rowLabel.textContent = row;
    tr.appendChild(rowLabel);
    let rowTotal = 0;
    RESOLUTION_COLUMNS.forEach(c => {
      const count = grid[row][c.key];
      rowTotal += count; colTotals[c.key] += count;
      const td = document.createElement('td');
      td.className = 'heatmap-cell';
      td.setAttribute('data-row', row);
      td.setAttribute('data-col', c.key);
      td.setAttribute('data-count', count);
      td.style.background = cellColor(count);
      td.textContent = count;
      tr.appendChild(td);
    });
    const totalTd = document.createElement('td');
    totalTd.className = 'heatmap-row-total';
    totalTd.textContent = rowTotal;
    tr.appendChild(totalTd);
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);

  const tfoot = document.createElement('tfoot');
  const footRow = document.createElement('tr');
  footRow.innerHTML = '<th>column total</th>' + RESOLUTION_COLUMNS.map(c => `<td>${colTotals[c.key]}</td>`).join('') + `<td><b>${total}</b></td>`;
  tfoot.appendChild(footRow);
  table.appendChild(tfoot);

  container.innerHTML = '';
  container.appendChild(table);
}

// ===========================================================================
// Reconstruction report page (#/incident/:id/report) -- Figure 6 source.
// Plain-flow HTML document (no absolute positioning), so it prints/exports
// cleanly with a normal print stylesheet -- no SVG-layout concerns at all.
// ===========================================================================
async function renderReportPage(root, shortId) {
  document.body.classList.add('theme-exhibit');
  const data = await loadIncident(shortId);
  const stepGroups = computeStepGroups(data.api_action_nodes); // same helper the interactive playback uses
  const { grid: resGrid, total: resTotal } = aggregateHeatmapGrid([data.all_flagged_nodes || []]);
  const pipelineCount = data.api_action_nodes.filter(n => n.placement === 'pipeline').length;
  const chronoCount = data.api_action_nodes.filter(n => n.placement === 'chronological').length;

  const datasetBadge = data.held_out
    ? '<span class="training-badge held-out-badge"><span class="dot"></span>Held-out — Phase 8 Step 3b evaluation set</span>'
    : '<span class="training-badge"><span class="dot"></span>Training set — not held-out</span>';

  const timelineHtml = stepGroups.map(g => `
    <div class="report-step ${g.is_pipeline_step ? '' : 'report-step-chronological'}">
      <div class="report-step-head">
        <span class="report-step-num">Step ${g.position}</span>
        <span class="pill placement-${g.is_pipeline_step ? 'pipeline' : 'chronological'}" style="background:${HUB_COLOR[g.ordering_source]};color:#fff;">${g.ordering_source.replace(/_/g, ' ')}</span>
        ${g.members.length > 1 ? `<span class="legend-note">(${g.members.length} simultaneous events)</span>` : ''}
      </div>
      <ul class="report-event-list">
        ${g.members.map(m => `
          <li class="placement-${m.placement}">
            <span class="pill" style="background:${m.technique_id ? TECHNIQUE_COLOR[m.technique_id] : NO_MATCH_COLOR};color:#fff;">${m.technique_id || 'no_match'}</span>
            <span class="report-event-name">${m.event_name}</span>
            <span class="report-resolution ${m.resolution_path}">${RESOLUTION_PATH_LABEL[m.resolution_path] || m.resolution_path}</span>
            <span class="legend-note">${m.placement === 'pipeline' ? `conf ${Math.round(m.technique_confidence * 100)}% / ` : ''}node ${Math.round(m.node_classification_confidence * 100)}%</span>
          </li>`).join('')}
      </ul>
    </div>`).join('');

  const breakdownRows = HEATMAP_ROWS.map(row => {
    const cells = RESOLUTION_COLUMNS.map(c => resGrid[row][c.key]);
    const rowTotal = cells.reduce((a, b) => a + b, 0);
    if (rowTotal === 0) return '';
    return `<tr><td>${row}</td>${cells.map(c => `<td>${c}</td>`).join('')}<td><b>${rowTotal}</b></td></tr>`;
  }).join('');

  const custody = data.custody || [];
  const custodyHtml = custody.length ? `
    <table class="custody-table">
      <thead><tr><th>stage</th><th>chain_hash</th><th>signature</th></tr></thead>
      <tbody>
        ${custody.map(c => `<tr><td>${c.stage_name}</td><td class="mono">${c.chain_hash.slice(0, 16)}...</td><td class="mono">${c.signature.slice(0, 16)}...</td></tr>`).join('')}
      </tbody>
    </table>
    <p class="legend-note">Sealed in <code>phase7\\forensiq_phase7\\custody_ledger.jsonl</code>
    (Ed25519-signed, hash-chained). ${custody.length} covering stage${custody.length > 1 ? 's' : ''} shown above.</p>
  ` : '<p class="legend-note">No custody seal recorded for this incident\'s artifacts.</p>';

  root.innerHTML = `
    <div class="list-page report-page">
      <header class="no-print">
        <a class="back-link" href="#/incident/${shortId}">&larr; Back to graph</a>
        <button id="export-btn" style="float:right;">Export / Print</button>
      </header>
      <header class="report-header">
        <h1>ForensIQ — Reconstruction Report</h1>
        <div class="sub">Incident <b>${data.short_id}</b> &middot; <span class="mono">${data.pass_id}</span></div>
        ${datasetBadge}
      </header>

      <h2 class="report-section-title">Ordered event timeline</h2>
      <div id="report-timeline">${timelineHtml}</div>

      <h2 class="report-section-title">Resolution path breakdown (all flagged nodes, incl. unresolved)</h2>
      <table class="heatmap-table report-breakdown-table" data-total="${resTotal}">
        <thead><tr><th>technique</th>${RESOLUTION_COLUMNS.map(c => `<th>${c.label}</th>`).join('')}<th>total</th></tr></thead>
        <tbody>${breakdownRows}</tbody>
      </table>
      <p class="legend-note">${resTotal} total flagged nodes for this incident, and all ${resTotal} appear in the timeline
      above (${data.api_action_nodes.length === resTotal ? 'reconciles exactly' : `MISMATCH: timeline shows ${data.api_action_nodes.length}`})
      -- ${pipelineCount} placed by real Phase 6 ordering (solid markers), ${chronoCount} placed chronologically by
      <code>event_time_utc</code> (hollow/dashed markers, unresolved).</p>

      <h2 class="report-section-title">Custody-chain seal status</h2>
      ${custodyHtml}

      <pre id="selftest-output"></pre>
    </div>
  `;
  document.getElementById('export-btn').onclick = () => window.print();
}

// ===========================================================================
// IncidentView -- owns layout state, filters, playback, and drawing for one
// incident's detail page.
// ===========================================================================
class IncidentView {
  constructor(data) {
    this.data = data;
    this.expandedClusters = new Set();
    this.activeFilters = {
      techniques: new Set(data.api_action_nodes.map(n => n.technique_id).filter(Boolean)),
      resolutionPaths: new Set(['deterministic', 'rag_fallback', 'unresolved']),
      nodeTypes: new Set([...new Set(data.api_action_nodes.map(() => 'api_action')), ...new Set(data.entity_nodes.map(n => n.node_type))]),
    };
    this.stepGroups = computeStepGroups(data.api_action_nodes);
    this.positions = this.stepGroups.map(g => g.position);
    this.playback = { index: -1, playing: false, timer: null, speedMs: 800 };
    this.byPositionCount = {};
    this.stepGroups.forEach(g => { this.byPositionCount[g.position] = g.members.length; });
  }

  mount() {
    this.presentationMode = false;
    this.buildPinnedLegend();
    this.buildLegend();
    this.buildPlaybackBar();
    this.buildCanvasControls();
    this.setupZoom();
    this.setupDetailPanelClose();
    this.setupChromeOffset();
    this.computeLayout();
    this.render();
    // Legibility fix (item 3): default to a readable ~8-step window instead
    // of the full incident. A 30+ step incident at full zoom-out is a wall
    // of unreadable tiny nodes (confirmed exporting Figure 6 -- see
    // fig6_c03bae7d_timeline.png's capture notes); this app should never
    // hand a user that view by default. Full-extent and 1:1 remain one
    // click away via #canvas-controls, and the minimap keeps the rest of
    // the timeline spatially reachable.
    this.applyDefaultViewport();
    this.buildMinimap();
  }

  // -------------------------------------------------------------------
  // Layout (expensive -- only on load or expand/collapse toggle)
  // -------------------------------------------------------------------
  computeLayout() {
    const data = this.data;
    const width = window.innerWidth, height = window.innerHeight;
    const leftMargin = 300;

    // Step centers are NOT evenly spaced: expanded clusters are pinned
    // (fx/fy), so the force simulation can never push two overlapping
    // pinned grids apart -- collisions between adjacent expanded clusters
    // have to be prevented up front by reserving enough horizontal room
    // per step, based on that step's actual rendered half-width (an
    // earlier version used a plain linear scale here and produced exactly
    // this class of cross-cluster overlap; see PHASE10B_STATUS.md).
    const BASE_HALF_WIDTH = 46; // covers a collapsed badge (max r=32) + margin
    const LABEL_PADDING = 12;
    const STEP_GAP = 60;
    const halfWidthByPosition = {};
    const stepLabelHalfByPosition = {};
    this.positions.forEach(p => {
      const members = data.api_action_nodes.filter(n => n.timeline_position === p);
      const isExpanded = members.length > BURST_COLLAPSE_THRESHOLD && this.expandedClusters.has(p);
      let shapeHalf;
      if (isExpanded) {
        const cols = Math.ceil(Math.sqrt(members.length));
        const spacing = 2 * (API_NODE_RADIUS + GRID_PADDING);
        shapeHalf = (cols * spacing) / 2 + 15;
      } else {
        shapeHalf = BASE_HALF_WIDTH;
      }
      // Label half-width: the step-label text ("step N") always renders here;
      // each member's event-name label also renders UNLESS it's hidden (the
      // existing burst_unordered display:none rule -- those labels don't
      // need horizontal room reserved for them since they're never drawn,
      // collapsed or expanded).
      const stepLabelHalf = measureTextWidth('step ' + p, STEP_LABEL_FONT) / 2 + LABEL_PADDING;
      stepLabelHalfByPosition[p] = stepLabelHalf;
      let labelHalf = stepLabelHalf;
      members.forEach(m => {
        if (m.ordering_source === 'burst_unordered') return;
        const w = measureTextWidth(m.event_name, NODE_LABEL_FONT);
        labelHalf = Math.max(labelHalf, w / 2 + LABEL_PADDING);
      });
      halfWidthByPosition[p] = Math.max(shapeHalf, labelHalf);
    });
    const xByPosition = {};
    let prevCenter = null, prevHalf = null;
    this.positions.forEach(p => {
      const half = halfWidthByPosition[p];
      const center = prevCenter === null ? (leftMargin + half) : (prevCenter + prevHalf + STEP_GAP + half);
      xByPosition[p] = center;
      prevCenter = center; prevHalf = half;
    });
    const xScale = (p) => xByPosition[p];
    this.xScale = xScale;
    this.halfWidthByPosition = halfWidthByPosition;

    const hubNodes = this.positions.map(p => {
      const members = data.api_action_nodes.filter(n => n.timeline_position === p);
      return {
        id: 'hub-' + p, kind: 'hub', position: p,
        ordering_source: stepOrderingSource(members), member_count: members.length,
        fx: xScale(p), fy: height / 2,
      };
    });
    // Step-label text ("step N") is plain SVG text with no collision
    // avoidance of its own -- it isn't even a simulation participant, so
    // nothing has ever pushed other nodes/entities away from it. A pinned,
    // invisible collision-only proxy at the label's real rendered position
    // (same fx/fy the label itself uses) with radius = the label's real
    // measured half-width fixes that without touching the hub circle's own
    // small radius (widening the hub itself would shove its own member
    // nodes away from their step, which is a real regression -- this proxy
    // is a separate node so it only affects OTHER nodes drifting nearby).
    const stepLabelGhosts = this.positions.map(p => ({
      id: 'steplabelghost-' + p, kind: 'step_label_ghost', position: p,
      fx: xScale(p), fy: height / 2 - 14, _radius: stepLabelHalfByPosition[p],
    }));

    // idToRenderId: maps every api_action node id to the id of whatever
    // actually gets drawn for it right now (itself, or its collapsed badge).
    const idToRenderId = {};
    const renderNodes = [];

    this.positions.forEach(p => {
      const members = data.api_action_nodes.filter(n => n.timeline_position === p);
      const isBurstCollapsible = members.length > BURST_COLLAPSE_THRESHOLD;
      const isExpanded = this.expandedClusters.has(p);

      if (isBurstCollapsible && !isExpanded) {
        const badgeId = 'cluster-' + p;
        members.forEach(m => { idToRenderId[m.id] = badgeId; });
        // technique_id/ordering_source: prefer a pipeline (resolved) member's
        // real value if the burst has one -- a badge can now be a mix of
        // resolved + chronologically-merged unresolved members (exact same
        // event_time_utc + event_name), and members[0] isn't guaranteed to
        // be the resolved one.
        const pipelineMember = members.find(m => m.placement === 'pipeline');
        renderNodes.push({
          id: badgeId, kind: 'cluster_badge', position: p,
          technique_id: pipelineMember ? pipelineMember.technique_id : null,
          ordering_source: stepOrderingSource(members),
          resolution_path: members.every(m => m.resolution_path === members[0].resolution_path) ? members[0].resolution_path : 'mixed',
          member_count: members.length, members,
          x: xScale(p), y: height / 2,
        });
      } else if (isBurstCollapsible && isExpanded) {
        // Deterministic grid layout -- NOT force simulation. Guaranteed
        // zero overlap by construction: grid spacing = 2*(radius+padding)
        // in both axes, so any two distinct cells clear both axes.
        const centerX = xScale(p), centerY = height / 2;
        gridLayout(members, centerX, centerY, API_NODE_RADIUS, GRID_PADDING);
        members.forEach(m => {
          idToRenderId[m.id] = m.id;
          renderNodes.push({ ...m, kind: 'api_action', position: p, fx: m.x, fy: m.y, _expanded: true });
        });
      } else {
        members.forEach(m => {
          idToRenderId[m.id] = m.id;
          renderNodes.push({ ...m, kind: 'api_action', position: p, x: xScale(p) + (seededJitter(m.id) - 0.5) * 30, y: height / 2 + (seededJitter(m.id + 'y') - 0.5) * 160 });
        });
      }
    });

    const entityNodes = data.entity_nodes.map(n => ({ ...n, kind: 'entity', x: width / 2 + (seededJitter(n.id) - 0.5) * 220, y: height / 2 + (seededJitter(n.id + 'y') - 0.5) * 320 }));

    const allSimNodes = [...hubNodes, ...stepLabelGhosts, ...renderNodes, ...entityNodes];

    const sequenceLinks = [];
    for (let i = 0; i < this.positions.length - 1; i++) {
      sequenceLinks.push({ source: 'hub-' + this.positions[i], target: 'hub-' + this.positions[i + 1], kind: 'sequence', step: this.positions[i + 1] });
    }
    // member -> own hub (skip for collapsed badges' hidden individual members; the badge itself gets one link)
    const memberLinks = [];
    const seenMemberLink = new Set();
    renderNodes.forEach(n => {
      const key = n.id + '|hub-' + n.position;
      if (!seenMemberLink.has(key)) { seenMemberLink.add(key); memberLinks.push({ source: n.id, target: 'hub-' + n.position, kind: 'member' }); }
    });

    // context edges, remapped through idToRenderId (collapsed members' edges
    // route to their badge instead), deduped after remapping.
    const contextLinkMap = new Map();
    data.context_edges.forEach(e => {
      const src = idToRenderId[e.source] !== undefined ? idToRenderId[e.source] : e.source;
      const tgt = idToRenderId[e.target] !== undefined ? idToRenderId[e.target] : e.target;
      if (src === tgt) return;
      const key = src + '|' + tgt + '|' + e.edge_type;
      if (!contextLinkMap.has(key)) contextLinkMap.set(key, { source: src, target: tgt, kind: 'context', edge_type: e.edge_type });
    });
    const contextLinks = [...contextLinkMap.values()];

    const linkForce = d3.forceLink([...sequenceLinks, ...memberLinks, ...contextLinks])
      .id(d => d.id)
      .distance(l => l.kind === 'sequence' ? 60 : (l.kind === 'member' ? 30 : 55))
      .strength(l => l.kind === 'sequence' ? 0 : (l.kind === 'member' ? 0.55 : 0.15));

    const sim = d3.forceSimulation(allSimNodes)
      .force('link', linkForce)
      .force('charge', d3.forceManyBody().strength(d => (d.kind === 'hub' || d.kind === 'step_label_ghost') ? 0 : (d.kind === 'entity' ? -110 : (d.kind === 'cluster_badge' ? -160 : -55))))
      .force('collide', d3.forceCollide().radius(d => {
        if (d.kind === 'hub') return 4;
        if (d.kind === 'step_label_ghost') return d._radius;
        if (d.kind === 'entity') return Math.max(17, measureTextWidth(d.label, NODE_LABEL_FONT) / 2 + LABEL_PADDING);
        if (d.kind === 'cluster_badge') return clusterBadgeRadius(d.member_count);
        // api_action: widen to cover its own label's footprint too, UNLESS
        // that label is hidden (burst_unordered), where the plain shape
        // radius is all that needs protecting.
        if (d.ordering_source === 'burst_unordered') return API_NODE_RADIUS;
        return Math.max(API_NODE_RADIUS, measureTextWidth(d.event_name, NODE_LABEL_FONT) / 2 + LABEL_PADDING);
      }).iterations(6))
      .force('x', d3.forceX(d => d.kind === 'api_action' && !d._expanded ? xScale(d.position) : (d.kind === 'cluster_badge' ? xScale(d.position) : width / 2))
        .strength(d => (d.kind === 'api_action' && !d._expanded) ? 0.45 : (d.kind === 'cluster_badge' ? 0.5 : (d.kind === 'hub' ? 0 : 0.02))))
      .force('y', d3.forceY(height / 2).strength(d => (d.kind === 'hub' || d._expanded) ? 0 : 0.02))
      .stop();

    // Fixed-tick deterministic settle -- NOT a timing/animation guess. The
    // page computes its final layout synchronously, before first paint, so
    // "how it looks in a screenshot" and "how it looks on load" are the same
    // thing by construction (this replaces the earlier, weaker screenshot-
    // only verification).
    const N_TICKS = 600;
    for (let i = 0; i < N_TICKS; i++) sim.tick();

    this.hubNodes = hubNodes;
    this.renderNodes = renderNodes;
    this.entityNodes = entityNodes;
    this.sequenceLinks = sequenceLinks;
    this.memberLinks = memberLinks;
    this.contextLinks = contextLinks;
    this.sim = sim;
  }

  // -------------------------------------------------------------------
  // Draw (full rebuild -- called on load and on expand/collapse)
  // -------------------------------------------------------------------
  render() {
    const svg = d3.select('#graph');
    svg.selectAll('*').remove();
    const defs = svg.append('defs');
    defs.append('marker').attr('id', 'arrow-sequence').attr('viewBox', '0 -5 10 10')
      .attr('refX', 9).attr('refY', 0).attr('markerWidth', 7).attr('markerHeight', 7).attr('orient', 'auto')
      .append('path').attr('d', 'M0,-5L10,0L0,5').attr('fill', 'var(--edge-sequence)');

    const zoomLayer = svg.append('g').attr('id', 'zoom-layer');
    this.zoomLayer = zoomLayer;
    if (this.currentZoomTransform) zoomLayer.attr('transform', this.currentZoomTransform);

    this.contextLinkSel = zoomLayer.append('g').attr('class', 'context-links')
      .selectAll('line').data(this.contextLinks).join('line')
      .attr('stroke', 'var(--edge-context)').attr('stroke-width', 1).attr('stroke-dasharray', '3,3').attr('opacity', 0.55)
      .attr('x1', d => d.source.x).attr('y1', d => d.source.y).attr('x2', d => d.target.x).attr('y2', d => d.target.y);

    this.memberLinkSel = zoomLayer.append('g').attr('class', 'member-links')
      .selectAll('line').data(this.memberLinks).join('line')
      .attr('stroke', 'var(--edge-member)').attr('stroke-width', 1).attr('opacity', 0.6)
      .attr('x1', d => d.source.x).attr('y1', d => d.source.y).attr('x2', d => d.target.x).attr('y2', d => d.target.y);

    this.sequenceLinkSel = zoomLayer.append('g').attr('class', 'sequence-links')
      .selectAll('line').data(this.sequenceLinks).join('line')
      .attr('stroke', 'var(--edge-sequence)').attr('stroke-width', 2.5).attr('marker-end', 'url(#arrow-sequence)').attr('opacity', 0.85)
      .attr('x1', d => d.source.x).attr('y1', d => d.source.y).attr('x2', d => d.target.x).attr('y2', d => d.target.y);

    zoomLayer.append('g').attr('class', 'step-labels')
      .selectAll('text').data(this.hubNodes).join('text')
      .attr('class', 'step-label').text(d => 'step ' + d.position)
      .attr('x', d => d.fx).attr('y', d => d.fy - 14);

    // Step marker: solid fill = real Phase 6 ordering (pipeline); hollow
    // (unfilled) + dashed outline = placed by event_time_utc only
    // (chronological) -- item 2's "immediately tell pipeline-ordered apart
    // from timestamp-ordered" requirement, applied to the step marker itself.
    zoomLayer.append('g').attr('class', 'hubs')
      .selectAll('circle').data(this.hubNodes).join('circle')
      .attr('r', d => 4 + Math.min(d.member_count, 20) * 0.6)
      .attr('fill', d => d.ordering_source === 'chronological' ? 'var(--surface)' : HUB_COLOR[d.ordering_source])
      .attr('stroke', d => d.ordering_source === 'chronological' ? HUB_COLOR.chronological : 'var(--node-stroke)')
      .attr('stroke-width', d => d.ordering_source === 'chronological' ? 1.6 : 1.2)
      .attr('stroke-dasharray', d => d.ordering_source === 'chronological' ? '2,1.5' : null)
      .attr('opacity', 0.9)
      .attr('cx', d => d.fx).attr('cy', d => d.fy);

    // ---- badges + regular nodes ----
    const drawables = [...this.renderNodes, ...this.entityNodes];
    const nodeSel = zoomLayer.append('g').attr('class', 'nodes')
      .selectAll('g.node').data(drawables, d => d.id).join('g')
      .attr('class', d => 'node ' + (d.kind === 'cluster_badge' ? 'cluster-badge' : ''))
      .attr('data-position', d => d.position !== undefined ? d.position : null)
      .style('cursor', 'pointer')
      .attr('transform', d => `translate(${d.x},${d.y})`);

    nodeSel.call(d3.drag()
      .on('start', (ev, d) => { d.fx = d.x; d.fy = d.y; })
      .on('drag', (ev, d) => {
        d.fx = ev.x; d.fy = ev.y;
        for (let i = 0; i < 8; i++) this.sim.tick();
        nodeSel.attr('transform', dd => `translate(${dd.x},${dd.y})`);
        this.updateLinkPositions();
      })
      .on('end', () => {}));

    nodeSel.filter(d => d.kind === 'cluster_badge').append('circle')
      .attr('class', 'node-shape')
      .attr('r', d => clusterBadgeRadius(d.member_count))
      .attr('fill', d => d.technique_id ? TECHNIQUE_COLOR[d.technique_id] : NO_MATCH_COLOR)
      .attr('stroke', 'var(--node-stroke)').attr('stroke-width', 2)
      .attr('stroke-dasharray', d => d.ordering_source === 'chronological' ? '3,2' : null);
    nodeSel.filter(d => d.kind === 'cluster_badge').append('text')
      .attr('class', 'cluster-badge-label').attr('dy', -2).text(d => '×' + d.member_count);
    nodeSel.filter(d => d.kind === 'cluster_badge').append('text')
      .attr('class', 'cluster-hint').attr('dy', 12).text('click to expand');

    // Node border encodes resolution_path: solid = deterministic, dashed =
    // rag_fallback, dotted = unresolved (chronologically placed, not a
    // MITRE-technique-colored node -- gray fill via NO_MATCH_COLOR instead).
    nodeSel.filter(d => d.kind !== 'cluster_badge').append('path')
      .attr('class', 'node-shape')
      .attr('d', d => symbolPath(d))
      .attr('fill', d => d.kind === 'entity' ? 'var(--entity-fill)' : (d.technique_id ? TECHNIQUE_COLOR[d.technique_id] : NO_MATCH_COLOR))
      .attr('stroke', d => d.kind === 'entity' ? 'var(--entity-stroke)' : 'var(--node-stroke)')
      .attr('stroke-width', d => d.kind === 'entity' ? 1.4 : 1.8)
      .attr('stroke-dasharray', d => {
        if (d.kind !== 'api_action') return null;
        if (d.resolution_path === 'rag_fallback') return '2,2';
        if (d.resolution_path === 'unresolved') return '1,2';
        return null;
      });

    // Label hidden for: real burst_unordered members (any size -- two
    // events tied for the same instant showing stacked-on-top-of-each-other
    // labels is its own kind of clutter, independent of cluster size), and
    // any expanded-grid member regardless of placement (pipeline or
    // chronological) -- a dense grid of 15-20 labels is unreadable either way.
    this.eventLabelSel = nodeSel.filter(d => d.kind !== 'cluster_badge').append('text')
      .attr('class', 'node-label').attr('dy', -11).attr('text-anchor', 'middle')
      .text(d => d.kind === 'api_action' ? d.event_name : d.label)
      .attr('display', d => (d.kind === 'api_action' && (d.ordering_source === 'burst_unordered' || d._expanded)) ? 'none' : null);

    this.nodeSel = nodeSel;

    nodeSel.on('click', (ev, d) => {
      ev.stopPropagation();
      if (d.kind === 'cluster_badge') { this.toggleCluster(d.position); return; }
      this.showDetail(d);
    });
    nodeSel.on('mousemove', (ev, d) => this.showTooltip(ev, d)).on('mouseleave', () => this.hideTooltip());

    // collapse affordance for expanded clusters
    this.positions.forEach(p => {
      if (!this.expandedClusters.has(p)) return;
      const members = this.data.api_action_nodes.filter(n => n.timeline_position === p);
      if (members.length <= BURST_COLLAPSE_THRESHOLD) return;
      const centerX = this.xScale(p), topY = window.innerHeight / 2 - (Math.ceil(Math.sqrt(members.length)) * (API_NODE_RADIUS + GRID_PADDING)) - 18;
      const g = zoomLayer.append('g').attr('class', 'collapse-btn').style('cursor', 'pointer')
        .attr('transform', `translate(${centerX},${topY})`)
        .on('click', (ev) => { ev.stopPropagation(); this.toggleCluster(p); });
      g.append('rect').attr('x', -46).attr('y', -11).attr('width', 92).attr('height', 20).attr('rx', 10)
        .attr('fill', 'var(--overlay-chip-bg)').attr('opacity', 0.9);
      g.append('text').attr('text-anchor', 'middle').attr('dy', 4).attr('fill', '#fff').attr('font-size', 10).text('⤢ collapse (' + members.length + ')');
    });

    svg.on('click', () => this.hideDetail());
    this.resolveLabelOverlaps();
    this.paint();
  }

  // -------------------------------------------------------------------
  // Deterministic label-overlap resolution (Phase 10e fix, part 2).
  // Widening collision radii to cover real label footprints (above) closes
  // most overlaps, but d3-force's collision is an iterative approximation,
  // not an exact constraint solver -- a few tight configurations settle
  // into a stable equilibrium with a small residual overlap that MORE
  // ticks/iterations doesn't resolve (confirmed: doubling both left the
  // exact same pixel overlaps). Rather than keep tuning force parameters
  // and hoping, this measures the REAL rendered getBoundingClientRect()
  // boxes after the simulation settles and directly nudges apart any pair
  // that still overlaps -- same "verify the real thing, don't assume"
  // principle as Part 1's deterministic grid, just applied as a correction
  // pass instead of an up-front guarantee (labels' real width can only be
  // known once real DOM text exists to measure).
  // Never touches shape-vs-shape pairs (Part 1's zero-overlap guarantee is
  // untouched) or pinned nodes (hub / step-label / expanded-grid members /
  // cluster badges keep their deterministic or spine-locked position).
  resolveLabelOverlaps() {
    const isMovable = (d) => d && (d.kind === 'entity' || (d.kind === 'api_action' && !d._expanded));

    // Phase 10f fix: the original version applied each pair's nudge
    // IMMEDIATELY (mutating d.x mid-pass) while still comparing against that
    // pass's STALE boxes for every other pair. A node in conflict with
    // several neighbors at once (routine once unresolved nodes ~3.5x'd node
    // counts) could get nudged 5-10 times in a single pass, each nudge
    // computed from geometry that was already stale from the previous nudge
    // -- a real, confirmed runaway: found nodes flung to negative screen
    // coordinates (e.g. a label box at left:-53) on 534e3724 after this
    // regression. Fixed by ACCUMULATING every pair's suggested nudge per
    // node within a pass (not applying immediately), then applying each
    // node's TOTAL for the pass once, clamped to a fixed max step -- bounded
    // per-pass movement regardless of how many simultaneous conflicts a
    // node is in.
    // A per-pass cap alone still allows unbounded drift ACROSS passes if a
    // node systematically "loses" against the same neighbors every pass
    // (confirmed: still happened with the per-pass cap in place, just
    // slower). totalDisplacement caps each node's cumulative move across
    // the WHOLE resolution run, so no node can be flung arbitrarily far --
    // it can still end up dimmed/dense-looking in a genuinely overcrowded
    // region, but it stays on-screen near its real step instead of at
    // runaway/negative coordinates.
    const MAX_PASSES = 24;
    const MAX_NUDGE_PER_PASS = 30;
    const MAX_TOTAL_DISPLACEMENT = 220;
    const totalDisplacement = new Map(); // owner datum -> cumulative |dx| applied so far
    for (let pass = 0; pass < MAX_PASSES; pass++) {
      const shapeEls = [...document.querySelectorAll('#graph .node-shape')].map(el => ({ el, kind: 'shape', owner: d3.select(el.parentNode).datum(), box: el.getBoundingClientRect() }));
      const nodeLabelEls = [...document.querySelectorAll('#graph .node-label')].map(el => ({ el, kind: 'label', owner: d3.select(el.parentNode).datum(), box: el.getBoundingClientRect() }));
      const stepLabelEls = [...document.querySelectorAll('#graph .step-label')].map(el => ({ el, kind: 'step-label', owner: d3.select(el).datum(), box: el.getBoundingClientRect() }));
      const all = [...shapeEls, ...nodeLabelEls, ...stepLabelEls].filter(e => e.box.width > 0 && e.box.height > 0);

      const pendingDelta = new Map(); // owner datum -> accumulated dx suggested this pass
      const addDelta = (owner, dx) => pendingDelta.set(owner, (pendingDelta.get(owner) || 0) + dx);

      for (let i = 0; i < all.length; i++) {
        for (let j = i + 1; j < all.length; j++) {
          const a = all[i], b = all[j];
          if (a.kind === 'shape' && b.kind === 'shape') continue; // Part 1's guarantee -- never touch
          if (a.owner === b.owner) continue; // a node's own shape+label pair, not a real conflict
          const ox = Math.min(a.box.right, b.box.right) - Math.max(a.box.left, b.box.left);
          const oy = Math.min(a.box.bottom, b.box.bottom) - Math.max(a.box.top, b.box.top);
          if (ox <= 0 || oy <= 0) continue;
          const aMovable = isMovable(a.owner), bMovable = isMovable(b.owner);
          if (!aMovable && !bMovable) continue; // both pinned -- can't resolve by nudging (none observed in practice)
          const aCenter = (a.box.left + a.box.right) / 2, bCenter = (b.box.left + b.box.right) / 2;
          const dir = aCenter <= bCenter ? -1 : 1;
          const nudge = Math.min(ox / 2 + 2, MAX_NUDGE_PER_PASS);
          if (aMovable && bMovable) { addDelta(a.owner, dir * nudge); addDelta(b.owner, -dir * nudge); }
          else if (aMovable) { addDelta(a.owner, dir * Math.min(2 * nudge, MAX_NUDGE_PER_PASS)); }
          else { addDelta(b.owner, -dir * Math.min(2 * nudge, MAX_NUDGE_PER_PASS)); }
        }
      }
      if (pendingDelta.size === 0) break;
      pendingDelta.forEach((dx, owner) => {
        let clamped = Math.max(-MAX_NUDGE_PER_PASS, Math.min(MAX_NUDGE_PER_PASS, dx));
        const usedSoFar = totalDisplacement.get(owner) || 0;
        const remainingBudget = MAX_TOTAL_DISPLACEMENT - usedSoFar;
        if (remainingBudget <= 0) return; // this node has already moved its full allowance -- leave it
        clamped = Math.sign(clamped) * Math.min(Math.abs(clamped), remainingBudget);
        totalDisplacement.set(owner, usedSoFar + Math.abs(clamped));
        owner.x += clamped;
        if (owner.fx != null) owner.fx = owner.x;
      });
      this.nodeSel.attr('transform', d => `translate(${d.x},${d.y})`);
      this.updateLinkPositions();
    }
  }

  updateLinkPositions() {
    this.sequenceLinkSel.attr('x1', d => d.source.x).attr('y1', d => d.source.y).attr('x2', d => d.target.x).attr('y2', d => d.target.y);
    this.memberLinkSel.attr('x1', d => d.source.x).attr('y1', d => d.source.y).attr('x2', d => d.target.x).attr('y2', d => d.target.y);
    this.contextLinkSel.attr('x1', d => d.source.x).attr('y1', d => d.source.y).attr('x2', d => d.target.x).attr('y2', d => d.target.y);
  }

  // Animated expand/collapse (item 3): the badge<->grid swap is a genuine
  // layout change (computeLayout() must rerun, force-settle, etc.), so
  // there's no way to tween the "before" and "after" DOM as one continuous
  // transition. What IS achievable, and what actually reads as "animated"
  // rather than "instant swap": fade the old representation out, rebuild,
  // then fade+pop the new representation in -- scoped to only the nodes at
  // this position, so the rest of the (unchanged) graph never flashes.
  // `immediate` bypasses the fade/pop entirely and rebuilds synchronously
  // (same behavior this method always had) -- used by the self-test suite
  // below, which reads DOM state right after calling this and would
  // otherwise race the animation's setTimeout/requestAnimationFrame.
  toggleCluster(position, immediate) {
    const rebuild = () => {
      if (this.expandedClusters.has(position)) this.expandedClusters.delete(position);
      else this.expandedClusters.add(position);
      this.computeLayout();
      this.render();
    };

    if (immediate) { rebuild(); return; }

    const outgoing = document.querySelectorAll(`#graph .node[data-position="${position}"]`);
    const FADE_MS = 140;
    outgoing.forEach(el => { el.style.transition = `opacity ${FADE_MS}ms ease`; el.style.opacity = '0'; });

    const rebuildAnimated = () => {
      rebuild();
      const incoming = [...document.querySelectorAll(`#graph .node[data-position="${position}"]`)];
      incoming.forEach(el => {
        el.classList.add('cluster-anim');
        el.style.opacity = '0';
        const base = el.getAttribute('transform') || '';
        el.setAttribute('transform', base + ' scale(0.35)');
      });
      // Force a reflow between the "start" state above and the "end" state
      // below so the browser actually animates the transition instead of
      // collapsing both writes into one frame.
      void document.getElementById('graph').getBoundingClientRect();
      requestAnimationFrame(() => {
        incoming.forEach(el => {
          el.style.opacity = '1';
          const base = (el.getAttribute('transform') || '').replace(/ scale\([^)]*\)$/, '');
          el.setAttribute('transform', base);
        });
      });
    };
    if (outgoing.length) setTimeout(rebuildAnimated, FADE_MS);
    else rebuildAnimated();
  }

  // -------------------------------------------------------------------
  // Paint (cheap -- filters + playback highlight, no layout recompute)
  // -------------------------------------------------------------------
  paint() {
    const f = this.activeFilters;
    const activePosition = this.playback.index >= 0 ? this.positions[this.playback.index] : null;

    // technique filter only constrains nodes that actually HAVE a technique
    // -- a null/no_match node (or a badge that's entirely unresolved
    // members) passes it trivially, same as an entity; its visibility is
    // controlled by the resolution_path filter's 'unresolved' entry instead.
    const techniqueMatches = (techId) => techId === null || f.techniques.has(techId);
    const nodeMatches = (d) => {
      if (d.kind === 'hub') return true;
      if (d.kind === 'cluster_badge') {
        return techniqueMatches(d.technique_id) && (d.resolution_path === 'mixed' || f.resolutionPaths.has(d.resolution_path)) && f.nodeTypes.has('api_action');
      }
      if (d.kind === 'api_action') return techniqueMatches(d.technique_id) && f.resolutionPaths.has(d.resolution_path) && f.nodeTypes.has('api_action');
      return f.nodeTypes.has(d.node_type); // entity
    };

    this.nodeSel.classed('node-dimmed', d => !nodeMatches(d));
    this.nodeSel.classed('node-active-step', d => activePosition !== null && d.position === activePosition);

    const linkVisible = (l) => {
      const s = typeof l.source === 'object' ? l.source : { kind: 'hub' };
      const t = typeof l.target === 'object' ? l.target : { kind: 'hub' };
      return nodeMatches(s) && nodeMatches(t);
    };
    this.contextLinkSel.classed('edge-dimmed', d => !linkVisible(d));
    this.memberLinkSel.classed('edge-dimmed', d => !linkVisible(d));
    this.sequenceLinkSel.classed('edge-active-step', d => activePosition !== null && d.step === activePosition);

    this.updatePlaybackReadout();
    this.updateMinimapViewport();
  }

  // -------------------------------------------------------------------
  // Pinned quick-reference legend: the MITRE technique color key, ALWAYS
  // visible -- unlike #legend (the full filter panel), this never scrolls
  // or collapses out of view. #legend itself now starts collapsed and is
  // reachable via the "Filters" toggle appended here, so the two panels
  // don't visually compete for the same top-left corner.
  // -------------------------------------------------------------------
  buildPinnedLegend() {
    const el = document.getElementById('legend-pinned');
    const techPresent = [...new Set(this.data.api_action_nodes.map(n => n.technique_id))].filter(Boolean);
    const items = techPresent.map(t => `<span class="pinned-item"><span class="pinned-swatch" style="background:${TECHNIQUE_COLOR[t]}"></span>${t}</span>`).join('');
    const unresolvedItem = `<span class="pinned-item"><span class="pinned-swatch" style="background:var(--no-match)"></span>unresolved</span>`;
    el.innerHTML = `${items}${unresolvedItem}<button class="pinned-toggle" id="legend-toggle">Filters &amp; shapes</button>`;
    document.getElementById('legend-toggle').onclick = () => {
      const panel = document.getElementById('legend');
      panel.classList.toggle('collapsed');
    };
  }

  // -------------------------------------------------------------------
  // Legend + filters
  // -------------------------------------------------------------------
  buildLegend() {
    const el = document.getElementById('legend');
    el.innerHTML = '';

    const addHeader = (t) => { const h = document.createElement('h2'); h.textContent = t; el.appendChild(h); };
    const addHint = (t) => { const p = document.createElement('div'); p.className = 'filter-hint'; p.textContent = t; el.appendChild(p); };

    addHeader('MITRE technique (node fill) — filter');
    addHint('Click to toggle visibility');
    const techPresent = [...new Set(this.data.api_action_nodes.map(n => n.technique_id))].filter(Boolean);
    techPresent.forEach(t => {
      const row = document.createElement('div');
      row.className = 'legend-row';
      row.innerHTML = `<span class="swatch" style="background:${TECHNIQUE_COLOR[t]}"></span><span class="lbl">${t}</span>`;
      row.onclick = () => {
        if (this.activeFilters.techniques.has(t)) this.activeFilters.techniques.delete(t); else this.activeFilters.techniques.add(t);
        row.classList.toggle('filtered-off', !this.activeFilters.techniques.has(t));
        this.paint();
      };
      el.appendChild(row);
    });

    addHeader('Node type (shape) — filter');
    const typesPresent = ['api_action', ...new Set(this.data.entity_nodes.map(n => n.node_type))];
    typesPresent.forEach(t => {
      const gen = d3.symbol().type(SYMBOL_BY_TYPE[t]).size(90);
      const row = document.createElement('div');
      row.className = 'legend-row';
      row.innerHTML = `<span class="shape-swatch"><svg width="16" height="16"><g transform="translate(8,8)"><path d="${gen()}" fill="var(--ink-secondary)"></path></g></svg></span><span class="lbl">${TYPE_LABEL[t]}</span>`;
      row.onclick = () => {
        if (this.activeFilters.nodeTypes.has(t)) this.activeFilters.nodeTypes.delete(t); else this.activeFilters.nodeTypes.add(t);
        row.classList.toggle('filtered-off', !this.activeFilters.nodeTypes.has(t));
        this.paint();
      };
      el.appendChild(row);
    });

    addHeader('Technique provenance (node border) — filter');
    addHint('Solid = deterministic rule match (reproducible). Dashed = AI-assisted RAG fallback (probabilistic — review before relying on it). Dotted = unresolved (no technique assigned).');
    [
      ['deterministic', null, 'Deterministic — rule-based lookup'],
      ['rag_fallback', '2,2', 'RAG fallback — AI-assisted, probabilistic'],
      ['unresolved', '1,2', 'Unresolved — no technique match'],
    ].forEach(([rp, dashArray, label]) => {
      if (!this.data.api_action_nodes.some(n => n.resolution_path === rp)) return;
      const row = document.createElement('div');
      row.className = 'legend-row';
      const dash = dashArray ? `stroke-dasharray="${dashArray}"` : '';
      row.innerHTML = `<span class="shape-swatch"><svg width="14" height="14"><circle cx="7" cy="7" r="5" fill="${rp === 'unresolved' ? 'var(--no-match)' : 'none'}" stroke="var(--ink-secondary)" stroke-width="2" ${dash}/></svg></span><span class="lbl">${label}</span>`;
      row.onclick = () => {
        if (this.activeFilters.resolutionPaths.has(rp)) this.activeFilters.resolutionPaths.delete(rp); else this.activeFilters.resolutionPaths.add(rp);
        row.classList.toggle('filtered-off', !this.activeFilters.resolutionPaths.has(rp));
        this.paint();
      };
      el.appendChild(row);
    });

    addHeader('Sequence step marker — pipeline vs. timestamp');
    addHint('Solid = real Phase 6 ordering; hollow/dashed = placed by event_time_utc only');
    const sourcesPresent = [...new Set(this.data.api_action_nodes.map(n => n.timeline_ordering_source))];
    sourcesPresent.forEach(s => {
      const row = document.createElement('div');
      row.className = 'legend-row';
      const isChrono = s === 'chronological';
      const dash = isChrono ? 'stroke-dasharray="2,1.5"' : '';
      row.innerHTML = `<span class="shape-swatch"><svg width="14" height="14"><circle cx="7" cy="7" r="5" fill="${isChrono ? 'none' : HUB_COLOR[s]}" stroke="${isChrono ? HUB_COLOR.chronological : 'var(--ink-secondary)'}" stroke-width="1.6" ${dash}/></svg></span><span class="lbl">${HUB_LABEL[s]}</span>`;
      el.appendChild(row);
    });

    addHeader('Large bursts (>' + BURST_COLLAPSE_THRESHOLD + ' nodes)');
    const note = document.createElement('div');
    note.className = 'legend-note';
    note.textContent = 'Collapse into a single badge (click to expand into a deterministic grid — never force-simulated, so it never overlaps regardless of cluster size).';
    el.appendChild(note);

    const note2 = document.createElement('p');
    note2.className = 'legend-note';
    note2.textContent = 'Drag to pan, scroll to zoom, drag a node to reposition it. Click any node for full detail; hover for a quick summary.';
    el.appendChild(note2);
  }

  // -------------------------------------------------------------------
  // Detail panel
  // -------------------------------------------------------------------
  setupDetailPanelClose() {
    document.getElementById('detail-close').onclick = () => this.hideDetail();
  }

  // The banner's subtitle line wraps to 2 lines at narrower viewport
  // widths (it's a long sentence), which changes the banner's real
  // rendered height -- a hardcoded top offset for #legend-stack /
  // #detail-panel would then sit partly UNDER the (opaque, higher
  // z-index) banner instead of below it. Measures the real banner height
  // and re-applies on resize, rather than assuming a fixed line count.
  setupChromeOffset() {
    const apply = () => {
      const banner = document.querySelector('header.banner');
      if (!banner) return;
      const top = Math.round(banner.getBoundingClientRect().height) + 12;
      const legendStack = document.getElementById('legend-stack');
      const detailPanel = document.getElementById('detail-panel');
      if (legendStack) legendStack.style.top = top + 'px';
      if (detailPanel) detailPanel.style.top = top + 'px';
    };
    apply();
    this._resizeHandler = apply;
    window.addEventListener('resize', this._resizeHandler);
    // The evidentiary summary block (item 5) grows asynchronously -- its
    // custody status starts as a one-line "Verifying..." placeholder and
    // is replaced by a multi-row hash-chain list once the live
    // /api/custody/<id> call resolves, well after this banner height was
    // first measured above. A plain resize listener never fires for that
    // (the WINDOW didn't resize, the banner's own content did) -- a
    // ResizeObserver on the banner element itself catches every future
    // height change generically (this one, a viewport-width-driven
    // subtitle rewrap, or anything else), not just the specific async
    // custody case that motivated it.
    const banner = document.querySelector('header.banner');
    if (banner && window.ResizeObserver) {
      this._bannerResizeObserver = new ResizeObserver(apply);
      this._bannerResizeObserver.observe(banner);
    }
  }
  hideDetail() { document.getElementById('detail-panel').classList.remove('open'); }
  showDetail(d) {
    const panel = document.getElementById('detail-panel');
    panel.classList.add('open');
    document.getElementById('detail-id').textContent = d.id;
    const title = document.getElementById('detail-title');
    const body = document.getElementById('detail-body');
    const confBar = (label, value) => {
      const pct = Math.round(value * 100);
      return `<dt>${label}</dt><dd>${pct}%<div class="conf-bar-track"><div class="conf-bar-fill" style="width:${pct}%"></div></div></dd>`;
    };
    if (d.kind === 'api_action') {
      title.textContent = d.event_name;
      const isPipeline = d.placement === 'pipeline';
      body.innerHTML = `
        <dt>Technique</dt><dd>${isPipeline ? `${d.technique_id} — ${d.technique_name}` : 'no_match (unresolved)'}</dd>
        <dt>Tactic</dt><dd>${d.tactic || '—'}</dd>
        ${isPipeline ? confBar('Technique confidence', d.technique_confidence) : ''}
        ${confBar('Node classification confidence', d.node_classification_confidence)}
        <dt>Resolution path</dt><dd>${RESOLUTION_PATH_LABEL[d.resolution_path] || d.resolution_path}</dd>
        <dt>Timeline placement</dt><dd>${isPipeline
          ? `step ${d.timeline_position} — ${d.ordering_source} (real Phase 6 ordering)`
          : `step ${d.timeline_position} — chronological (by event_time_utc; no real ordering_position exists for unresolved nodes)`}</dd>
        <dt>RL triage decision</dt><dd>${d.rl_action_name || '—'}</dd>
        <dt>Event time (UTC)</dt><dd>${d.event_time_utc}</dd>
      `;
    } else {
      title.textContent = TYPE_LABEL[d.node_type];
      const extra = Object.entries(d)
        .filter(([k]) => !['id', 'kind', 'node_type', 'label', 'index', 'x', 'y', 'vx', 'vy', 'fx', 'fy'].includes(k))
        .map(([k, v]) => `<dt>${k}</dt><dd>${v === null ? '—' : v}</dd>`).join('');
      body.innerHTML = `<dt>Label</dt><dd>${d.label}</dd>${extra}`;
    }
  }

  showTooltip(ev, d) {
    const tooltip = document.getElementById('tooltip');
    tooltip.style.opacity = 1;
    if (d.kind === 'cluster_badge') {
      tooltip.innerHTML = `<strong>${d.member_count} events</strong> &middot; ${d.technique_id || 'no_match'}<br><span class="muted">step ${d.position} — ${d.ordering_source}</span><br><span class="muted">click to expand</span>`;
    } else if (d.kind === 'api_action') {
      const isPipeline = d.placement === 'pipeline';
      tooltip.innerHTML = `<strong>${d.event_name}</strong> &middot; ${d.technique_id || 'no_match'}<br><span class="muted">${d.technique_name || '(unresolved)'}</span><br>resolution: ${RESOLUTION_PATH_LABEL[d.resolution_path] || d.resolution_path} &middot; step ${d.timeline_position} (${isPipeline ? d.ordering_source : 'chronological'})<br><span class="muted">click for full detail</span>`;
    } else {
      tooltip.innerHTML = `<strong>${d.node_type.replace('_', ' ')}</strong><br><span class="muted">${d.label}</span><br><span class="muted">click for full detail</span>`;
    }
    tooltip.style.left = (ev.pageX + 14) + 'px';
    tooltip.style.top = (ev.pageY + 10) + 'px';
  }
  hideTooltip() { document.getElementById('tooltip').style.opacity = 0; }

  // -------------------------------------------------------------------
  // Zoom / pan
  // -------------------------------------------------------------------
  setupZoom() {
    const svg = d3.select('#graph');
    const zoom = d3.zoom().scaleExtent([0.3, 4]).on('zoom', (ev) => {
      this.currentZoomTransform = ev.transform;
      if (this.zoomLayer) this.zoomLayer.attr('transform', ev.transform);
      this.updateMinimapViewport();
    });
    this.zoomBehavior = zoom; // kept so applyDefaultViewport()/fitAllSteps()/etc. can drive it programmatically
    svg.call(zoom);
    svg.on('mousedown.grab', () => svg.classed('grabbing', true));
    svg.on('mouseup.grab', () => svg.classed('grabbing', false));
  }

  // Applies a d3-zoom transform both to the live zoom behavior (so it
  // composes correctly with the next scroll/drag) and to the zoomLayer --
  // the same mechanism setupZoom()'s own handler uses, just invoked
  // programmatically instead of from a user gesture.
  applyZoomTransform(transform, animate) {
    const svg = d3.select('#graph');
    if (!this.zoomBehavior) return;
    if (animate) svg.transition().duration(320).call(this.zoomBehavior.transform, transform);
    else svg.call(this.zoomBehavior.transform, transform);
  }

  // Default window (item 3, primary legibility fix): fit roughly the first
  // 8 timeline steps (or however many with real width the viewport can
  // hold at a legible scale, whichever is smaller) instead of the whole
  // incident. Horizontal-only fit, vertically centered on height/2 (the
  // same reference every node/hub position already uses).
  computeWindowTransform(startIdx, stepCount) {
    const innerW = window.innerWidth, innerH = window.innerHeight;
    const n = this.positions.length;
    const lastIdx = Math.min(n - 1, startIdx + stepCount - 1);
    const p0 = this.positions[startIdx], p1 = this.positions[lastIdx];
    const margin = 90;
    const xStart = this.xScale(p0) - (this.halfWidthByPosition[p0] || 60) - margin;
    const xEnd = this.xScale(p1) + (this.halfWidthByPosition[p1] || 60) + margin;
    const spanW = Math.max(1, xEnd - xStart);
    let scale = Math.min(1.15, innerW / spanW);
    scale = Math.max(0.3, Math.min(4, scale));
    const tx = innerW / 2 - ((xStart + xEnd) / 2) * scale;
    const ty = innerH / 2 - (innerH / 2) * scale;
    return d3.zoomIdentity.translate(tx, ty).scale(scale);
  }
  defaultWindowStepCount() { return Math.min(8, this.positions.length); }
  applyDefaultViewport() {
    if (!this.positions.length) return;
    this.applyZoomTransform(this.computeWindowTransform(0, this.defaultWindowStepCount()), false);
  }
  // "Fit all" -- the old full-extent behavior, still available on demand
  // (canvas-controls button), just no longer the default.
  fitAllSteps() {
    if (!this.zoomLayer || !this.zoomLayer.node()) return;
    const bbox = this.zoomLayer.node().getBBox();
    if (!bbox.width || !bbox.height) return;
    const innerW = window.innerWidth, innerH = window.innerHeight, pad = 0.92;
    let scale = Math.min(innerW / bbox.width, innerH / bbox.height) * pad;
    scale = Math.max(0.3, Math.min(4, scale));
    const tx = innerW / 2 - (bbox.x + bbox.width / 2) * scale;
    const ty = innerH / 2 - (bbox.y + bbox.height / 2) * scale;
    this.applyZoomTransform(d3.zoomIdentity.translate(tx, ty).scale(scale), true);
  }
  resetZoomIdentity() { this.applyZoomTransform(d3.zoomIdentity, true); }
  // Recenter on one step at whatever scale the user is currently at --
  // used by minimap clicks and the jump-to-step control.
  centerOnStep(stepIndex) {
    const p = this.positions[stepIndex];
    if (p === undefined) return;
    const scale = this.currentZoomTransform ? this.currentZoomTransform.k : 1;
    const innerW = window.innerWidth, innerH = window.innerHeight;
    const tx = innerW / 2 - this.xScale(p) * scale;
    const ty = innerH / 2 - (innerH / 2) * scale;
    this.applyZoomTransform(d3.zoomIdentity.translate(tx, ty).scale(scale), true);
  }

  // -------------------------------------------------------------------
  // Canvas controls: fit-window / fit-all / reset / presentation mode.
  // Deliberately separate from #legend / #playback-bar so it reads as one
  // coherent "view controls" affordance.
  // -------------------------------------------------------------------
  buildCanvasControls() {
    const el = document.getElementById('canvas-controls');
    el.innerHTML = `
      <button class="canvas-ctrl-btn" id="ctrl-window" title="Reset to the default readable window">&#8862; Default window</button>
      <button class="canvas-ctrl-btn" id="ctrl-fit-all" title="Zoom out to fit the entire incident">&#8690; Fit all</button>
      <button class="canvas-ctrl-btn" id="ctrl-reset" title="Reset to 1:1 scale">1:1</button>
    `;
    document.getElementById('ctrl-window').onclick = () => this.applyZoomTransform(this.computeWindowTransform(0, this.defaultWindowStepCount()), true);
    document.getElementById('ctrl-fit-all').onclick = () => this.fitAllSteps();
    document.getElementById('ctrl-reset').onclick = () => this.resetZoomIdentity();

    // Kept in its own element, outside #canvas-controls, so it's the one
    // control that survives .presentation-mode's chrome-hide rule --
    // otherwise turning presentation mode ON would hide the only button
    // that turns it back OFF. Esc is the other way out.
    const presEl = document.getElementById('presentation-toggle');
    presEl.innerHTML = `<button class="canvas-ctrl-btn" id="ctrl-presentation" title="Hide UI chrome for a clean canvas screenshot (Esc to exit)">&#9633; Presentation mode</button>`;
    const presBtn = document.getElementById('ctrl-presentation');
    const setPresentation = (on) => {
      this.presentationMode = on;
      document.querySelector('.detail-page').classList.toggle('presentation-mode', on);
      presBtn.classList.toggle('active', on);
      presBtn.textContent = on ? '✕ Exit presentation mode' : '□ Presentation mode';
    };
    presBtn.onclick = () => setPresentation(!this.presentationMode);
    this._escHandler = (ev) => { if (ev.key === 'Escape' && this.presentationMode) setPresentation(false); };
    document.addEventListener('keydown', this._escHandler);
  }

  // -------------------------------------------------------------------
  // Playback
  // -------------------------------------------------------------------
  buildPlaybackBar() {
    const bar = document.getElementById('playback-bar');
    bar.innerHTML = `
      <svg id="minimap"></svg>
      <div class="pb-controls-row">
        <button id="pb-back" title="Step back">&#9664;</button>
        <button id="pb-play" class="primary" title="Play/Pause">&#9654;</button>
        <button id="pb-fwd" title="Step forward">&#9654;&#9654;</button>
        <span class="step-readout" id="pb-readout">step —</span>
        <select id="pb-speed" title="Playback speed">
          <option value="1400">0.5x</option>
          <option value="800" selected>1x</option>
          <option value="350">2x</option>
        </select>
        <span class="jump-form">
          jump to
          <input type="number" id="pb-jump-input" min="0" max="${this.positions.length - 1}" placeholder="step #">
          <button id="pb-jump-go">Go</button>
        </span>
      </div>
    `;
    document.getElementById('pb-back').onclick = () => this.stepPlayback(-1);
    document.getElementById('pb-fwd').onclick = () => this.stepPlayback(1);
    document.getElementById('pb-play').onclick = () => this.togglePlay();
    document.getElementById('pb-speed').onchange = (ev) => {
      this.playback.speedMs = Number(ev.target.value);
      if (this.playback.playing) { this.stopPlayTimer(); this.startPlayTimer(); }
    };
    const doJump = () => {
      const input = document.getElementById('pb-jump-input');
      const p = Number(input.value);
      const idx = this.positions.indexOf(p);
      if (idx === -1) return;
      this.playback.index = idx;
      this.paint();
      this.centerOnStep(idx);
    };
    document.getElementById('pb-jump-go').onclick = doJump;
    document.getElementById('pb-jump-input').addEventListener('keydown', (ev) => { if (ev.key === 'Enter') doJump(); });
  }

  // -------------------------------------------------------------------
  // Minimap / step-scrubber: a compressed overview strip of every step,
  // colored by ordering_source, with a draggable window rect showing what
  // the main canvas currently has in view -- keeps a 30+ step incident
  // spatially navigable without ever needing the (illegible) full zoom-out.
  // -------------------------------------------------------------------
  buildMinimap() {
    const svg = d3.select('#minimap');
    const el = document.getElementById('minimap');
    const w = el.clientWidth || 800, h = 28;
    svg.attr('viewBox', `0 0 ${w} ${h}`);
    this._minimapW = w; this._minimapH = h;

    const n = this.positions.length;
    const tickX = (i) => 6 + (i * (w - 12)) / Math.max(1, n - 1);
    this._minimapTickX = tickX;

    svg.selectAll('*').remove();
    svg.append('rect').attr('class', 'mm-track').attr('x', 0).attr('y', h / 2 - 3).attr('width', w).attr('height', 6).attr('rx', 3);
    svg.append('g').attr('class', 'mm-ticks').selectAll('circle').data(this.stepGroups).join('circle')
      .attr('class', 'mm-tick')
      .attr('cx', (d, i) => tickX(i)).attr('cy', h / 2).attr('r', 3)
      .attr('fill', d => HUB_COLOR[d.ordering_source] || HUB_COLOR.chronological);
    this._minimapViewportRect = svg.append('rect').attr('class', 'mm-viewport').attr('y', 2).attr('height', h - 4).attr('rx', 4);
    this._minimapPlayhead = svg.append('line').attr('class', 'mm-playhead').attr('y1', 1).attr('y2', h - 1);

    svg.on('click', (ev) => {
      if (ev.target === this._minimapViewportRect.node()) return; // handled by drag below
      const [mx] = d3.pointer(ev);
      const idx = this.nearestStepIndexForX(mx);
      this.centerOnStep(idx);
    });
    this._minimapViewportRect.call(d3.drag().on('drag', (ev) => {
      const idx = this.nearestStepIndexForX(ev.x);
      this.centerOnStep(idx);
    }));

    this.updateMinimapViewport();
  }
  nearestStepIndexForX(mx) {
    const n = this.positions.length;
    let best = 0, bestDist = Infinity;
    for (let i = 0; i < n; i++) {
      const d = Math.abs(this._minimapTickX(i) - mx);
      if (d < bestDist) { bestDist = d; best = i; }
    }
    return best;
  }
  // Maps the current zoom transform's visible x-range (in graph
  // coordinates) onto the minimap's compressed step-index axis, so the
  // rect always reflects real pan/zoom state -- not a separate tracked value.
  updateMinimapViewport() {
    if (!this._minimapViewportRect || !this.positions.length) return;
    const t = this.currentZoomTransform || d3.zoomIdentity;
    const innerW = window.innerWidth;
    const graphXStart = -t.x / t.k, graphXEnd = (innerW - t.x) / t.k;
    const xs = this.positions.map(p => this.xScale(p));
    const minX = xs[0], maxX = xs[xs.length - 1] || xs[0];
    const span = Math.max(1, maxX - minX);
    const frac0 = Math.max(0, Math.min(1, (graphXStart - minX) / span));
    const frac1 = Math.max(0, Math.min(1, (graphXEnd - minX) / span));
    const w = this._minimapW || 800;
    const px0 = 6 + frac0 * (w - 12), px1 = 6 + frac1 * (w - 12);
    this._minimapViewportRect.attr('x', Math.min(px0, px1)).attr('width', Math.max(2, Math.abs(px1 - px0)));

    if (this._minimapPlayhead) {
      if (this.playback.index >= 0) {
        this._minimapPlayhead.attr('x1', this._minimapTickX(this.playback.index)).attr('x2', this._minimapTickX(this.playback.index)).style('opacity', 1);
      } else {
        this._minimapPlayhead.style('opacity', 0);
      }
    }
  }

  stepPlayback(delta) {
    const n = this.positions.length;
    this.playback.index = ((this.playback.index < 0 ? -1 : this.playback.index) + delta + n + n) % n;
    this.paint();
  }
  togglePlay() {
    this.playback.playing = !this.playback.playing;
    document.getElementById('pb-play').innerHTML = this.playback.playing ? '&#10074;&#10074;' : '&#9654;';
    if (this.playback.playing) {
      if (this.playback.index < 0) this.playback.index = 0;
      this.startPlayTimer();
    } else {
      this.stopPlayTimer();
    }
  }
  startPlayTimer() {
    this.playback.timer = setInterval(() => {
      const n = this.positions.length;
      this.playback.index = (this.playback.index + 1) % n;
      this.paint();
    }, this.playback.speedMs);
  }
  stopPlayTimer() { if (this.playback.timer) clearInterval(this.playback.timer); this.playback.timer = null; }
  updatePlaybackReadout() {
    const readout = document.getElementById('pb-readout');
    if (!readout) return;
    if (this.playback.index < 0) { readout.textContent = 'step —'; return; }
    const p = this.positions[this.playback.index];
    const n = this.byPositionCount[p];
    readout.textContent = `step ${p} (${this.playback.index + 1}/${this.positions.length}) — ${n} event${n > 1 ? 's' : ''}`;
  }
}

// ===========================================================================
// Deterministic grid layout for expanded clusters -- pure function of
// member count and center point, zero randomness, provably non-overlapping:
// any two distinct grid cells differ by >= `spacing` on at least one axis,
// and spacing = 2*(radius+padding) > 2*radius, so bounding circles/boxes of
// radius `radius` never touch.
// ===========================================================================
function gridLayout(members, centerX, centerY, radius, padding) {
  const n = members.length;
  const cols = Math.ceil(Math.sqrt(n));
  const rows = Math.ceil(n / cols);
  const spacing = 2 * (radius + padding);
  const startX = centerX - ((cols - 1) * spacing) / 2;
  const startY = centerY - ((rows - 1) * spacing) / 2;
  members.forEach((m, i) => {
    const col = i % cols, row = Math.floor(i / cols);
    m.x = startX + col * spacing;
    m.y = startY + row * spacing;
  });
}

function clusterBadgeRadius(count) { return Math.min(14 + count * 0.4, 32); }

function symbolPath(d) {
  const t = SYMBOL_BY_TYPE[d.node_type] || d3.symbolCircle;
  const size = d.node_type === 'api_action' ? 130 : 170;
  return d3.symbol().type(t).size(size)();
}

// ===========================================================================
// Self-test: real, programmatic bounding-box overlap check against the
// live-rendered DOM (getBoundingClientRect, not modeled x/y/radius) -- run
// via ?selftest=1[&expand=all] on a #/incident/<id> route. Writes a plain-
// text result into #selftest-output and document.title so a headless
// `--dump-dom` capture can read it back without any timing assumptions
// (computeLayout() is fully synchronous -- there is no animation frame to
// race against).
// ===========================================================================
function maybeRunSelftest() {
  const params = new URLSearchParams(location.search);
  if (params.get('selftest') !== '1') return;
  const route = parseHash();

  if (route.view === 'heatmap') { runHeatmapSelftest(); return; }
  if (route.view === 'report') { runReportSelftest(); return; }

  const view = window.__currentIncidentView;
  if (!view) return;

  if (params.get('test') === 'interactions') { runInteractionSelftest(view); return; }
  if (params.get('test') === 'labels') { runLabelOverlapSelftest(view); return; }
  if (params.get('test') === 'timeline') { runTimelineSelftest(view); return; }

  if (params.get('expand') === 'all') {
    view.positions.forEach(p => {
      const members = view.data.api_action_nodes.filter(n => n.timeline_position === p);
      if (members.length > BURST_COLLAPSE_THRESHOLD) view.expandedClusters.add(p);
    });
    view.computeLayout();
    view.render();
  }

  const nodeEls = document.querySelectorAll('#graph .node-shape');
  const boxes = [...nodeEls].map(el => el.getBoundingClientRect());
  let overlapCount = 0;
  const overlapExamples = [];
  for (let i = 0; i < boxes.length; i++) {
    for (let j = i + 1; j < boxes.length; j++) {
      const a = boxes[i], b = boxes[j];
      const overlapsX = a.left < b.right && b.left < a.right;
      const overlapsY = a.top < b.bottom && b.top < a.bottom;
      if (overlapsX && overlapsY) {
        overlapCount++;
        if (overlapExamples.length < 5) overlapExamples.push(i + '-' + j);
      }
    }
  }
  const result = {
    incident: view.data.short_id,
    viewport_width: window.innerWidth,
    expand_all: params.get('expand') === 'all',
    visible_node_count: boxes.length,
    overlapping_pairs: overlapCount,
    overlap_examples: overlapExamples,
  };
  const text = 'SELFTEST_RESULT ' + JSON.stringify(result);
  document.getElementById('selftest-output').textContent = text;
  document.title = text;
  console.log(text);
}

// Functional check for filters/playback/expand-collapse -- exercises the
// same code paths the UI buttons call, then reads back real DOM state
// (classes actually applied, node counts actually rendered) rather than
// just confirming no exception was thrown.
function runInteractionSelftest(view) {
  const checks = {};

  // 1. Technique filter: turn one present technique off, confirm at least
  // one node actually gets dimmed, and that the dimmed count matches how
  // many api_action/badge nodes carry that technique.
  const someTech = [...view.activeFilters.techniques][0];
  const expectedDimmed = [...document.querySelectorAll('#graph .node')]
    .filter(el => d3.select(el).datum() && d3.select(el).datum().technique_id === someTech).length;
  view.activeFilters.techniques.delete(someTech);
  view.paint();
  const actualDimmed = document.querySelectorAll('#graph .node.node-dimmed').length;
  checks.technique_filter = { technique: someTech, expected_dimmed_at_least: expectedDimmed, actual_dimmed: actualDimmed, pass: actualDimmed >= expectedDimmed && actualDimmed > 0 };
  view.activeFilters.techniques.add(someTech); view.paint(); // restore

  // 2. Node-type filter: turn off 'iam_principal' (present in every
  // selected incident), confirm those nodes dim and others don't.
  if (view.activeFilters.nodeTypes.has('iam_principal')) {
    view.activeFilters.nodeTypes.delete('iam_principal');
    view.paint();
    const iamEls = [...document.querySelectorAll('#graph .node')].filter(el => d3.select(el).datum().node_type === 'iam_principal');
    const allIamDimmed = iamEls.length > 0 && iamEls.every(el => el.classList.contains('node-dimmed'));
    checks.node_type_filter = { iam_principal_count: iamEls.length, all_dimmed: allIamDimmed, pass: allIamDimmed };
    view.activeFilters.nodeTypes.add('iam_principal'); view.paint();
  }

  // 3. Playback: step forward twice, confirm the active step's node count
  // matches the real per-position count, and that the group activates
  // together (burst siblings all highlighted at once, not one at a time).
  view.playback.index = -1;
  view.stepPlayback(1);
  view.stepPlayback(1);
  const activePosition = view.positions[view.playback.index];
  const expectedActiveCount = view.byPositionCount[activePosition];
  const actualActiveEls = document.querySelectorAll('#graph .node.node-active-step').length;
  // active count may be 1 (badge, representing the whole group) or the
  // full member count (small/expanded groups) -- both are correct
  // representations of "this step's events", so accept either.
  const activeOk = actualActiveEls === 1 || actualActiveEls === expectedActiveCount;
  checks.playback = { step_index: view.playback.index, position: activePosition, expected_member_count: expectedActiveCount, actual_highlighted_elements: actualActiveEls, pass: activeOk };

  // 4. Expand/collapse: find a collapsible position, toggle it open,
  // confirm the badge disappears and member count increases by the right
  // amount; toggle closed again, confirm it reverts exactly.
  const collapsiblePos = view.positions.find(p => view.byPositionCount[p] > BURST_COLLAPSE_THRESHOLD);
  if (collapsiblePos !== undefined) {
    const beforeCount = document.querySelectorAll('#graph .node').length;
    view.toggleCluster(collapsiblePos, true); // immediate: skip the fade/pop animation for a synchronous, racefree check
    const afterExpandCount = document.querySelectorAll('#graph .node').length;
    const badgeGoneWhenExpanded = document.querySelector('#graph .node.cluster-badge[data-position="' + collapsiblePos + '"]') === null;
    view.toggleCluster(collapsiblePos, true);
    const afterCollapseCount = document.querySelectorAll('#graph .node').length;
    checks.expand_collapse = {
      position: collapsiblePos,
      before: beforeCount, after_expand: afterExpandCount, after_collapse: afterCollapseCount,
      expected_delta: view.byPositionCount[collapsiblePos] - 1,
      pass: (afterExpandCount - beforeCount) === (view.byPositionCount[collapsiblePos] - 1) && afterCollapseCount === beforeCount,
    };
  }

  const allPass = Object.values(checks).every(c => c.pass);
  const result = { incident: view.data.short_id, all_pass: allPass, checks };
  const text = 'SELFTEST_INTERACTIONS ' + JSON.stringify(result);
  document.getElementById('selftest-output').textContent = text;
  document.title = text;
  console.log(text);
}

// Timeline completeness/ordering self-test (Phase 10f, item 5): checks the
// unified timeline_position axis directly against the source data --
// (a) every flagged node (resolved + unresolved) appears exactly once
//     across all computeStepGroups() members, no more, no less;
// (b) chronologically-placed (unresolved) nodes' timeline_position order
//     matches their own event_time_utc order (non-decreasing);
// (c) explicit count check that no unresolved node got silently dropped
//     (all_flagged_nodes' unresolved count === api_action_nodes' chronological count).
function runTimelineSelftest(view) {
  const data = view.data;
  const steps = computeStepGroups(data.api_action_nodes);
  const allMembers = steps.flatMap(s => s.members);

  const flaggedIds = (data.all_flagged_nodes || []).map(n => n.id);
  const timelineIds = allMembers.map(m => m.id);
  const idCounts = {};
  timelineIds.forEach(id => { idCounts[id] = (idCounts[id] || 0) + 1; });
  const missing = flaggedIds.filter(id => !(id in idCounts));
  const duplicated = Object.entries(idCounts).filter(([, c]) => c > 1).map(([id]) => id);
  const extraneous = timelineIds.filter(id => !flaggedIds.includes(id));

  const chronoMembers = allMembers.filter(m => m.placement === 'chronological');
  let chronoOrderViolations = [];
  for (let i = 1; i < chronoMembers.length; i++) {
    const prev = chronoMembers[i - 1], cur = chronoMembers[i];
    if (cur.timeline_position > prev.timeline_position && cur.event_time_utc < prev.event_time_utc) {
      chronoOrderViolations.push({ prev_id: prev.id, prev_time: prev.event_time_utc, prev_pos: prev.timeline_position,
                                     cur_id: cur.id, cur_time: cur.event_time_utc, cur_pos: cur.timeline_position });
    }
  }
  // Global check too: the WHOLE merged sequence (pipeline + chronological
  // together) should be non-decreasing in event_time_utc across
  // timeline_position, since that's the entire point of interleaving by time.
  const sortedByPosition = [...allMembers].sort((a, b) => a.timeline_position - b.timeline_position);
  let globalOrderViolations = [];
  for (let i = 1; i < sortedByPosition.length; i++) {
    if (sortedByPosition[i].event_time_utc < sortedByPosition[i - 1].event_time_utc) {
      globalOrderViolations.push({
        prev_id: sortedByPosition[i - 1].id, prev_time: sortedByPosition[i - 1].event_time_utc,
        cur_id: sortedByPosition[i].id, cur_time: sortedByPosition[i].event_time_utc,
      });
    }
  }

  const unresolvedInFlagged = (data.all_flagged_nodes || []).filter(n => n.resolution_path === 'unresolved').length;
  const chronologicalInTimeline = allMembers.filter(m => m.placement === 'chronological').length;

  const result = {
    incident: data.short_id,
    flagged_count: flaggedIds.length,
    timeline_count: timelineIds.length,
    counts_match: flaggedIds.length === timelineIds.length,
    missing_from_timeline: missing.length, missing_examples: missing.slice(0, 5),
    duplicated_in_timeline: duplicated.length, duplicated_examples: duplicated.slice(0, 5),
    extraneous_in_timeline: extraneous.length,
    unresolved_in_all_flagged: unresolvedInFlagged,
    chronological_in_timeline: chronologicalInTimeline,
    unresolved_reconciles: unresolvedInFlagged === chronologicalInTimeline,
    chrono_order_violations: chronoOrderViolations.length,
    chrono_order_examples: chronoOrderViolations.slice(0, 5),
    global_order_violations: globalOrderViolations.length,
    global_order_examples: globalOrderViolations.slice(0, 5),
    all_pass: missing.length === 0 && duplicated.length === 0 && extraneous.length === 0
      && unresolvedInFlagged === chronologicalInTimeline && chronoOrderViolations.length === 0
      && globalOrderViolations.length === 0,
  };
  const text = 'SELFTEST_TIMELINE ' + JSON.stringify(result);
  document.getElementById('selftest-output').textContent = text;
  document.title = text;
  console.log(text);
}

// Label overlap self-test (item 4, follow-up review): the Phase 10b overlap
// self-test only ever measured `.node-shape` boxes (the circles/paths/
// badges), which are the only elements the force simulation's collision
// force keeps apart. `.node-label` (event name text) and `.step-label`
// ("step N" text) are plain SVG text with no collision avoidance at all --
// positioned at a fixed offset above whatever position the simulation gave
// their node, so two nodes that don't overlap AS SHAPES can still have
// overlapping TEXT. This checks real getBoundingClientRect() boxes for
// every visible node-shape + node-label + step-label element, at whatever
// zoom/expand state the page is currently in (no forced expand=all -- this
// runs at default zoom to match what a user actually sees on load).
function runLabelOverlapSelftest(view) {
  const ownerOf = (el, kind) => kind === 'step-label' ? d3.select(el).datum() : d3.select(el.parentNode).datum();
  const shapeEls = [...document.querySelectorAll('#graph .node-shape')].map(el => ({ el, kind: 'shape', owner: ownerOf(el, 'shape'), box: el.getBoundingClientRect() }));
  const nodeLabelEls = [...document.querySelectorAll('#graph .node-label')].map(el => ({ el, kind: 'node-label', text: el.textContent, owner: ownerOf(el, 'node-label'), box: el.getBoundingClientRect() }));
  const stepLabelEls = [...document.querySelectorAll('#graph .step-label')].map(el => ({ el, kind: 'step-label', text: el.textContent, owner: ownerOf(el, 'step-label'), box: el.getBoundingClientRect() }));
  const all = [...shapeEls, ...nodeLabelEls, ...stepLabelEls].filter(e => e.box.width > 0 && e.box.height > 0);

  // "same-owner" pairs (a node's own shape sitting near/under its own
  // label) are excluded from the real overlap count -- that's the intended
  // label-to-icon relationship (dy=-11 places the label just above its own
  // shape by design), not a case of two DIFFERENT things' visual identity
  // being confused. Reported separately (own_label_touch) for transparency
  // rather than silently dropped.
  const overlaps = [], ownLabelTouches = [];
  for (let i = 0; i < all.length; i++) {
    for (let j = i + 1; j < all.length; j++) {
      const a = all[i], b = all[j];
      if (a.kind === 'shape' && b.kind === 'shape') continue; // shape-vs-shape already covered by Phase 10b's overlap self-test
      const ox = Math.min(a.box.right, b.box.right) - Math.max(a.box.left, b.box.left);
      const oy = Math.min(a.box.bottom, b.box.bottom) - Math.max(a.box.top, b.box.top);
      if (ox > 0 && oy > 0) {
        const entry = {
          a_kind: a.kind, a_text: a.text || null, a_box: rectOf(a.box),
          b_kind: b.kind, b_text: b.text || null, b_box: rectOf(b.box),
          overlap_px: { x: Math.round(ox), y: Math.round(oy) },
        };
        if (a.owner === b.owner) ownLabelTouches.push(entry);
        else overlaps.push(entry);
      }
    }
  }

  // step 3 / step 7 x-range: the step-label elements carry the real x
  // position the sequence spine placed that step at -- use those, not a
  // guess, to scope which overlaps are "near step 3/7".
  const stepX = {};
  stepLabelEls.forEach(s => { const m = s.text.match(/step (\d+)/); if (m) stepX[m[1]] = (s.box.left + s.box.right) / 2; });
  const nearSteps = [3, 7].filter(s => stepX[s] !== undefined);
  const nearStepOverlaps = overlaps.filter(o => nearSteps.some(s => {
    const cx = stepX[s];
    const aMid = (o.a_box.left + o.a_box.right) / 2, bMid = (o.b_box.left + o.b_box.right) / 2;
    return Math.abs(aMid - cx) < 80 || Math.abs(bMid - cx) < 80;
  }));

  const result = {
    incident: view.data.short_id,
    zoom_state: view.currentZoomTransform ? 'panned/zoomed' : 'default (identity)',
    elements_checked: all.length,
    shapes: shapeEls.length, node_labels: nodeLabelEls.length, step_labels: stepLabelEls.length,
    total_label_involving_overlaps: overlaps.length,
    own_label_touches_excluded: ownLabelTouches.length,
    step_x_positions: stepX,
    overlaps_near_step_3_or_7: nearStepOverlaps.length,
    near_step_overlap_examples: nearStepOverlaps.slice(0, 10),
    all_overlap_examples: overlaps.slice(0, 10),
    own_label_touch_examples: ownLabelTouches.slice(0, 10),
  };
  const text = 'SELFTEST_LABELS ' + JSON.stringify(result);
  document.getElementById('selftest-output').textContent = text;
  document.title = text;
  console.log(text);
}
function rectOf(r) { return { left: Math.round(r.left), top: Math.round(r.top), right: Math.round(r.right), bottom: Math.round(r.bottom) }; }

// Heatmap self-test: independently re-fetches the same incident JSON the
// page already rendered from, recomputes the grid in a second, separate
// code path (plain reduce over the raw node lists, not calling
// aggregateHeatmapGrid), and diffs every rendered cell's data-count against
// that independent recomputation plus the actual visible cell text.
async function runHeatmapSelftest() {
  const grid = window.__lastHeatmapGrid;
  const total = window.__lastHeatmapTotal;
  if (!grid) { document.title = 'SELFTEST_HEATMAP {"error":"no grid rendered"}'; return; }

  const manifest = await loadManifest();
  const dataset = document.querySelector('.heatmap-table').getAttribute('data-dataset');
  const incidents = manifest.incidents.filter(inc => (inc.held_out ? 'held_out' : 'training') === dataset);
  const independentGrid = {};
  HEATMAP_ROWS.forEach(r => { independentGrid[r] = {}; RESOLUTION_COLUMNS.forEach(c => { independentGrid[r][c.key] = 0; }); });
  let independentTotal = 0;
  for (const inc of incidents) {
    const d = await loadIncident(inc.short_id);
    (d.all_flagged_nodes || []).forEach(n => {
      const row = n.technique_id || 'no_match';
      const col = n.resolution_path === 'deterministic' ? 'resolved_lookup' : n.resolution_path === 'rag_fallback' ? 'resolved_rag' : 'unresolved';
      independentGrid[row][col]++; independentTotal++;
    });
  }

  const mismatches = [];
  let cellsChecked = 0;
  document.querySelectorAll('.heatmap-cell').forEach(td => {
    cellsChecked++;
    const row = td.getAttribute('data-row'), col = td.getAttribute('data-col');
    const renderedAttr = Number(td.getAttribute('data-count'));
    const renderedText = Number(td.textContent);
    const expected = independentGrid[row][col];
    if (renderedAttr !== expected || renderedText !== expected) {
      mismatches.push({ row, col, rendered_attr: renderedAttr, rendered_text: renderedText, expected_independent: expected });
    }
  });

  const result = {
    dataset, incident_count: incidents.length,
    cells_checked: cellsChecked, total_from_render: total, total_independent_recompute: independentTotal,
    totals_match: total === independentTotal,
    mismatches, all_pass: mismatches.length === 0 && total === independentTotal,
  };
  const text = 'SELFTEST_HEATMAP ' + JSON.stringify(result);
  document.getElementById('selftest-output').textContent = text;
  document.title = text;
  console.log(text);
}

// Report self-test: checks the rendered DOM's actual counts (timeline event
// count, technique badge count, breakdown-table totals, custody row count)
// against the same incident JSON's real fields -- not "did it throw."
async function runReportSelftest() {
  const shortId = parseHash().shortId;
  const data = await loadIncident(shortId);

  const renderedEventCount = document.querySelectorAll('#report-timeline li').length;
  const expectedEventCount = data.api_action_nodes.length;

  // ordering_source pills (one per step) are also `.pill` but live in .report-step-head, not the <li> list -- count those separately
  const stepHeadPills = document.querySelectorAll('.report-step-head .pill').length;
  const eventTechniquePills = document.querySelectorAll('#report-timeline li .pill').length;

  const breakdownTable = document.querySelector('.report-breakdown-table');
  const breakdownTotal = Number(breakdownTable.getAttribute('data-total'));
  const expectedBreakdownTotal = (data.all_flagged_nodes || []).length;

  const custodyRows = document.querySelectorAll('.custody-table tbody tr').length;
  const expectedCustodyRows = (data.custody || []).length;

  const stepGroups = computeStepGroups(data.api_action_nodes);
  const expectedStepCount = stepGroups.length;
  const renderedStepCount = document.querySelectorAll('.report-step').length;

  const checks = {
    event_count: { rendered: renderedEventCount, expected: expectedEventCount, pass: renderedEventCount === expectedEventCount },
    technique_badge_count: { rendered: eventTechniquePills, expected: expectedEventCount, pass: eventTechniquePills === expectedEventCount },
    step_count: { rendered: renderedStepCount, expected: expectedStepCount, pass: renderedStepCount === expectedStepCount, step_head_pills: stepHeadPills },
    breakdown_total: { rendered: breakdownTotal, expected: expectedBreakdownTotal, pass: breakdownTotal === expectedBreakdownTotal },
    custody_rows: { rendered: custodyRows, expected: expectedCustodyRows, pass: custodyRows === expectedCustodyRows },
  };
  const allPass = Object.values(checks).every(c => c.pass);
  const result = { incident: shortId, held_out: !!data.held_out, all_pass: allPass, checks };
  const text = 'SELFTEST_REPORT ' + JSON.stringify(result);
  document.getElementById('selftest-output').textContent = text;
  document.title = text;
  console.log(text);
}

// ===========================================================================
// Boot
// ===========================================================================
if (!location.hash) location.hash = '#/';
else router();
