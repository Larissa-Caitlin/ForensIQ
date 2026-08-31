# ForensIQ — AI-Driven Cloud Attack Reconstruction Using Heterogeneous Graph Neural Networks

ForensIQ is a cloud forensic system that reconstructs the causal timeline of
an attack from real AWS CloudTrail logs, maps it to MITRE ATT&CK, and
produces a cryptographically signed, court-defensible chain of custody — all
four properties delivered together, which no prior system does
simultaneously.

## The gap in prior work

1. **No causal timeline reconstruction** — existing systems classify
   individual events; they don't order them or establish which event caused
   which.
2. **Evaluation on simulated logs only** — published results are typically
   validated against synthetic or simulated telemetry, not real cloud
   incidents.
3. **No MITRE ATT&CK alignment** — detections aren't mapped to a recognized
   technique taxonomy.
4. **No chain of custody** — without a cryptographic record of how a
   finding was produced, the output isn't legally admissible; it's an
   assertion, not proof.

No prior system delivers all four together. ForensIQ's contribution is the
conjunction, not any one property in isolation.

## Pipeline

```
Stratus Red Team CloudTrail collection
  -> schema normalization
  -> heterogeneous graph construction
  -> RL sequential triage agent
  -> Heterogeneous Graph Neural Network (type-specific message passing)
  -> MITRE ATT&CK mapping
  -> SHA-256 hash chaining + Ed25519 signing (continuous, every stage)
  -> D3.js visualization (presentation layer)
```

- **RL sequential triage** admits, defers, or discards each event based on
  session history. Deferred events return to the RL agent's own queue, not
  to graph construction. Its reward balances reconstruction accuracy,
  false-positive rate, and latency.
- **HGNN** performs type-specific message passing over the heterogeneous
  graph — it is the technique classifier, not the RL agent.
- **MITRE mapping** tries a deterministic lookup first; a RAG/LLM fallback
  only engages when the deterministic path can't resolve a technique.
- **Sealing is continuous, not a final step.** SHA-256 hash chaining and
  Ed25519 signing are applied at every stage above, not appended once at
  the end.
- **D3.js visualization** is a presentation layer over the reconstructed
  output, not a research contribution of this project.

## Graph

Five node types: IAM principals, S3 buckets, EC2 instances, API actions,
sessions.

| | |
|---|---|
| Nodes (post-deduplication) | 33,506 |
| — IAM principals | 156 |
| — Sessions | 462 |
| — EC2 instances | 61 |
| — S3 buckets | 15 |
| — API actions | 32,812 |
| Edges | 58,144 across 7 typed edge types |

## Dataset

24 genuine AWS incidents (6 full / 10 contained / 8 recon), derived from
32,819 raw CloudTrail records via Stratus Red Team detonations.

- **19 training incidents**, **5 held-out** (fixed split, never touched
  during development): `c03bae7d`, `8bc379a5`, `794cee0d`, `4b50e67a`,
  `b3797aa3`.
- **5 MITRE ATT&CK techniques covered:** T1078.004, T1580, T1552.005,
  T1136.003, T1485.

## Results, on held-out incidents

Reported exactly as measured — a system built for evidentiary use has to be
legible about where it's weak, not just where it's strong.

- **Node identification precision: 1.000** — a designed property of the
  closed-world, confidence-gated pipeline, not coincidence.
- **Node identification recall: 0.141** — the honest cost of that same
  precision-first design.
- **T1136.003** shows a genuine, stable generalization gap, confirmed on
  both training and held-out data — not fixed here, stated as a limitation.
- **T1485's low recall is a threshold-interaction artifact, not a modeling
  failure:** 96% of its false negatives were correctly node-classified by
  the underlying model but fell below the pre-declared 0.70 RAG-eligibility
  confidence gate before ever reaching the mapping stage.
- Two evaluation axes are reported: **node identification precision/recall**
  (comparable to the reimplemented baselines below) and
  **ordering/reconstruction agreement** (unique to this system — prior work
  has no reconstruction capability to benchmark against).

## Baselines

All three are reimplemented rather than taken from the original papers'
reported numbers, and evaluated against this project's real, held-out data:

- **Alharthi (2024)**, reimplemented and evaluated on real held-out data —
  10-seed sweep: training precision 0.509–0.967, held-out precision
  0.482–0.927 (mean 0.640 ± 0.170).
- **Adediran et al. (2026)** — evaluated on the training sample only; the
  held-out run was skipped as disproportionate cost for a non-core-lineage
  comparator.
- **Rule-based classifier without the HGNN** — an ablation of this
  pipeline.

## Chain of custody

A 13-entry SHA-256/Ed25519 ledger, verified clean. It includes intermediate
buggy runs, not just clean final outputs — that inclusion is what makes the
custody chain forensically credible, not a limitation to hide.

## Design differentiators

- **No LLMs in the analytical pipeline.** The RL agent and the HGNN never
  call an LLM. A language model is used only at the RAG fallback layer for
  MITRE mapping, because of hallucination risk and non-determinism.
- **RL performs sequential, session-aware triage** — not generic
  false-positive suppression.
- **Ground truth is a hard architectural boundary.** It is never embedded
  in node objects.

## Limitations

Stated plainly, as a credibility signal, not a footnote:

- **Recall is low (0.141)** on held-out node identification — the direct
  cost of the precision-first, closed-world design above.
- **T1136.003 has a genuine, stable generalization gap**, present on both
  training and held-out data.
- **All results come from a curated 24-incident dataset**, not large-scale
  production traffic.

## Repository structure

```
forensiq/
  phase1/    CloudTrail collection (Stratus Red Team detonations)
  phase2/    Schema normalization
  phase3/    Heterogeneous graph construction
  phase4/    RL sequential triage agent (PPO)
  phase5/    HGNN training
  phase6/    MITRE ATT&CK mapping (deterministic lookup + RAG fallback)
  phase7/    Cryptographic custody chain (SHA-256 + Ed25519)
             forensiq_phase7/keys/private/  -- signing key, gitignored, never committed
  phase8/    Held-out evaluation + reimplemented baselines
  phase10/   D3.js investigation dashboard + live Flask API
    api/       Flask backend (server.py, incidents.py, sources.py)
    app/       Static frontend (index.html, app.js, styles.css)
  landing-page/  Public GitHub Pages showcase (static HTML/CSS/JS)
```

There is no `phase9` — phases are numbered by development milestone, not
strictly sequentially; Phase 10 (the visualization dashboard) follows
directly from Phase 8 (held-out evaluation).

Each phase folder contains its own `PHASE*_STATUS.md` / `PHASE*_SUMMARY.md`
documents recording that phase's exact methodology and commands.

## Setup and running

**Dependencies.** There is currently no `requirements.txt` or
`environment.yml` in this repo; the project venv was built incrementally.
The packages actually in use include `torch`, `torch-geometric`, `Flask`,
`cryptography`, `networkx`, `requests`, and `numpy`. Install these into a
virtual environment before running anything.

**Regenerating pipeline artifacts.** `.gitignore` excludes large,
regenerable binaries (`graph.pt`, HGNN/PPO checkpoints) and the raw AWS
CloudTrail logs they're built from, so a fresh clone does not include the
graph the dashboard reads. To reproduce them, work through `phase1` →
`phase8` in order — each phase folder's own status docs (e.g.
`phase3/PHASE3_SUMMARY.md`) document that phase's exact regeneration
command. If you already have `graph.pt` and Phase 6/7/8 outputs from a
prior run, place them in their expected phase folders and skip straight to
running the dashboard below.

**Running the dashboard** (two servers, both required — see
`phase10/api/README.md` and `phase10/app/README.md`):

```
# Terminal 1 -- the live API (reads real pipeline artifacts fresh on every request)
python phase10/api/server.py
# -> serves http://localhost:5001

# Terminal 2 -- the frontend (plain static file server, no build step)
cd phase10/app
python -m http.server 8000
# -> serves http://localhost:8000
```

Or start both together with the convenience launcher:

```
python phase10/run_dev.py
```

Then open **http://localhost:8000/index.html** (`#/dashboard` for the
incident dashboard). Neither server persists across sessions — restart both
after a reboot or a terminal closing.

**Public landing page.** `landing-page/` is a static, dependency-light
HTML/CSS/JS page (no build step) deployable as-is to GitHub Pages, or served
locally with any static file server, e.g. `python -m http.server 8081` from
inside `landing-page/`.

## Citation / paper status

This project is the basis for a submission to IEEE IEMCON, with a planned
journal extension. Publication is not yet confirmed or accepted.

## License

MIT — see [LICENSE](LICENSE).
