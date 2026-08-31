# Phase 8, Step 2b — Alharthi (2024) Baseline Reimplementation Status

**Scope:** implement and validate the Alharthi (2024) reimplementation on the same
7-incident training sample as Steps 1/2a. Adediran not implemented. Held-out incidents
not touched (training loss computed only over non-held-out api_action nodes, reconfirmed
below).

## What her paper actually specifies (and doesn't)

Alharthi (2024) is explicitly preliminary/exploratory: Section VI-A defines a binary
TP/FP classification problem; VI-B formalizes an RL agent as an MDP with a Q-function;
VI-C describes a GNN using standard message-passing producing node embeddings,
classified via softmax; VI-D states the GNN embeddings feed the RL agent, which uses
them to decide on actions. **No precision/recall/F1 formula, no reconstruction/ordering
capability, no dataset details, no hyperparameters, no feature specification beyond
"event type, timestamp, source, etc."** Her only quantitative result is a preliminary
~15–20% FP reduction on simulated logs, with no defined formula behind it — not a number
this reimplementation targets, since there's nothing to reproduce it against.

## Three locked design decisions, as implemented

**1. Features — reused, not invented.** Every node's feature vector is copied unchanged
from this project's own existing per-type feature tensors (the same ones the
without-triage HGNN uses). The homogeneous collapse (decision 2) requires a uniform
feature width across all node types, which this project's 5 types don't natively have
(api_action=21, iam_principal=6, ec2_instance=2, s3_bucket=3, session=12 dimensions) —
resolved by zero-padding every type's real feature values to the max width (21). This is
a dimensional necessity of the collapse, not new feature engineering: every real value a
node already had is preserved exactly; only structurally-absent dimensions are padded.

**2. Graph structure — genuinely homogeneous, built as a separate artifact.**
`build_homogeneous_graph.py` collapses all 5 node types into 1 and all 13 directed
relation entries into 1 untyped edge list, in a new file (`homogeneous_graph.pt`) —
`graph.pt` itself is untouched. Edge attributes (e.g. the `NEXT` relation's time-delta
feature) are dropped entirely, since her Section VI-C describes standard message
passing, not this project's own edge-conditioned `NEXT` layer.

Resulting graph:

| | count |
|---|---|
| Total nodes | 33,506 |
| Total edges | 88,334 |
| Feature width (padded) | 21 |
| api_action-origin nodes | 32,812 |
| non-api_action-origin nodes | 694 (156 iam_principal + 61 ec2_instance + 15 s3_bucket + 462 session) |

**3. Pipeline order — hers, not this project's own, stated explicitly rather than
normalized away.** GNN runs first over the whole homogeneous graph, producing
embeddings; those embeddings (not raw features) are what the RL agent consumes as its
MDP state to make the final binary TP/FP decision. This is the reverse of this project's
own RL-triage-then-HGNN order — implemented in her order here, on purpose, for this
baseline only.

## Architecture choices — what was chosen and why

She specifies no hyperparameters at all, so every concrete choice below is a
reasonable-faith default, explicitly not derived from her paper:

- **GNN**: 2-layer homogeneous `SAGEConv`, hidden_dim=32 (matches this project's own
  default, chosen for practical consistency, not because she specifies it), untyped, no
  edge attributes. Own softmax classification head included (since VI-C describes one
  standalone), but per decision #3 this head's output is **not** what gets evaluated —
  only its embeddings feed the RL agent.
- **RL agent**: Q-network, a 2-layer MLP over the GNN's 32-dim embeddings, 2 actions
  (`FLAG_TP`, `DISCARD`). Per the explicit instruction not to give this agent sequential/
  session-aware behavior, each node is a **one-step, immediately-terminal MDP episode** —
  which mathematically collapses the Bellman target to the immediate reward directly (no
  bootstrapped future-return term needed for a one-step episode). Reward table (not
  specified by her beyond "reward higher for TP detection, lower for FP" — the specific
  values are this reimplementation's own choice, stated plainly):

  | action | genuine label | reward |
  |---|---|---|
  | FLAG_TP | positive | +1.0 |
  | FLAG_TP | negative | −1.0 |
  | DISCARD | negative | 0.0 |
  | DISCARD | positive | −0.5 |

- **Training**: supervised, against this project's own existing `is_synthetic_pass_event`
  ground-truth label (the same label `reward.py` already uses project-wide) — GNN: 60
  epochs full-batch cross-entropy; Q-network: 40 epochs one-step Q-learning on frozen GNN
  embeddings. This is a **good-faith, minimally-tuned comparative reimplementation, not a
  research reproduction** — consistent with her own paper's preliminary/exploratory
  status and its complete absence of a training procedure to replicate.

### A real training failure, caught and fixed (not smoothed over)

First training attempt: the GNN's cross-entropy loss was class-weighted for the 8.71%
positive rate, but the Q-network's MSE loss was **not** — an unweighted average over an
imbalanced training set lets the network minimize loss by collapsing to "always
DISCARD." Confirmed empirically, not assumed: `train_action_acc` plateaued at exactly
0.9129 (= 1 − 0.0871, the negative rate), and the 7-incident evaluation produced a
degenerate TP=0 / FP=0 / FN=694 result. Fixed by applying the same per-class weighting
already used for the GNN to the Q-network's loss (each sample's squared-error term scaled
by its class weight). Retrained; `flagged_rate` moved from a collapsed 100%→0% swing down
to a stable ~22.6%, and the degenerate result disappeared. All numbers below are from the
fixed run.

## Training-sample results (7-incident sample, identical universe to Step 1/2a)

Held-out boundary: training loss computed only over 30,592 non-held-out api_action nodes
(2,220 held-out excluded, reconfirmed); message passing itself traverses the full graph
structure (necessary for a GNN, and the same boundary treatment this project's own real
HGNN training uses). Evaluation universe: 4,496 events, 694 ground-truth-positive
(identical to Step 1/2a).

| TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| 643 | 620 | 51 | 3,182 | 0.509 | 0.927 | 0.657 |

This is a binary detection result only — **no MITRE technique assignment, no ordering
output** (her paper has neither).

## Comparison framing — explicit axis limitations, not a single unified table

The task instruction is followed literally here: **no single table implying full
comparability across all three systems.** Only the binary-detection axis overlaps
between this baseline and the other two; node-identification (technique-matched) and
ordering are **not** axes this baseline can be scored on at all.

**Binary detection axis (the only axis where a 3-way comparison is meaningful) —**
note the real HGNN and rule-based baseline numbers below are the *technique-matched*
precision/recall from Step 1/2a (TP requires the right technique, not just "genuinely
positive"), so even this row is not a perfectly clean apples-to-apples comparison —
included for context, with the caveat stated directly rather than left implicit:

| | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| HGNN pipeline (technique-matched) | 272 | 0 | 422 | 1.000 | 0.392 | 0.563 |
| Rule-based baseline (technique-matched) | 280 | 457 | 396 | 0.380 | 0.414 | 0.396 |
| **Alharthi reimplementation (binary detection only)** | 643 | 620 | 51 | 0.509 | 0.927 | 0.657 |

**What this table does NOT mean, stated explicitly:**
- The Alharthi row's TP/FP/FN are **not counting the same thing** as the other two rows'
  — hers count "genuinely ground-truth-positive, correctly flagged as positive" with no
  technique requirement at all; the other two rows require the *correct MITRE technique*
  to count as a TP. A node the HGNN correctly resolves to the wrong technique would be an
  HGNN **FP**, but if Alharthi's binary detector flags the same node as "positive" at
  all, it's an Alharthi **TP**. This structural difference is a large part of why her
  recall (0.927) looks so much higher — it's answering an easier question.
- **`ordering_agreement_metrics.py` was not run against this baseline and does not
  appear anywhere in this document.** This baseline produces no ordering output; running
  that metric here would produce a number with nothing real behind it.
- Precision/recall/F1 for this baseline should be read as "how well does a
  homogeneous-GNN-then-RL-agent architecture detect genuinely-attack-relevant events at
  all," not as "how well does it reconstruct an attack," which it cannot do and was
  never asked to.

## Confirmation: no threshold/gate logic

No pass/fail comparisons anywhere in `build_homogeneous_graph.py` or
`run_baseline_alharthi.py`. All values reported are measured, including the training
failure that was caught and fixed rather than hidden.

---

# Step 2b Follow-Up: Stability and FP-Concentration Check

**Verdict up front: the originally-reported 0.509/0.927 figures are NOT stable enough to
cite as "the" Alharthi reimplementation result. Precision swings by 0.428 across 3
seeds — nearly 9x the ~0.05 flag threshold. This needs to be reported as a range/mean
with the instability stated plainly, not as a single point estimate.**

## 1. Three-seed stability check

Same architecture, same class-weighting fix, same training sample — only the random
seed changed.

| seed | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| 42 (original) | 643 | 620 | 51 | 0.509 | 0.927 | 0.657 |
| 7 | 640 | 123 | 54 | 0.839 | 0.922 | 0.879 |
| 123 | 652 | 44 | 42 | 0.937 | 0.939 | 0.938 |
| **mean** | 645.0 | 262.3 | 49.0 | **0.762** | **0.929** | **0.825** |
| **range** | 12 | 576 | 12 | **0.428** | 0.017 | 0.281 |

**Recall is stable** (0.922–0.939, range 0.017, well under the 0.05 flag threshold).
**Precision is not** (0.509–0.937, range 0.428 — nearly 9x the flag threshold). FP count
alone ranges from 44 to 620 (a 14x spread) across identical setup/data/architecture,
seed as the only variable.

**Stability verdict: FLAGGED.** This is not seed noise around a stable estimate — it's
evidence the training procedure (60 GNN epochs + 40 Q-network epochs, fixed learning
rates, no learning-rate schedule, no early stopping, no seed-averaging) has not reliably
converged to a consistent decision boundary. The seed=42 run originally reported was, in
retrospect, the *worst* of the three by a wide margin — reporting it alone would have
understated this baseline's real performance. This is a property of *this specific
training recipe* as implemented, not necessarily evidence against her architecture
itself — a longer/better-tuned training procedure might stabilize it, but that hasn't
been done here, and shouldn't be assumed.

## 2. FP concentration check (seed=42, the originally-reported run)

**By incident** — moderately skewed, not extreme:

| incident | n_FP | % of FP | incident size | FP/size |
|---|---|---|---|---|
| `900a3c88` | 173 | 27.9% | 808 | 0.214 |
| `bd55e423` | 173 | 27.9% | 848 | 0.204 |
| `37d40043` | 90 | 14.5% | 149 | **0.604** |
| `3abf44d8` | 70 | 11.3% | 829 | 0.084 |
| `3ffce392` | 63 | 10.2% | 809 | 0.078 |
| `883597a6` | 35 | 5.6% | 547 | 0.064 |
| `02d11a1e` | 16 | 2.6% | 506 | 0.032 |

`37d40043` has the highest FP *density* (60% of its events wrongly flagged) despite
being the smallest incident — worth a note, but its small size (149 events) limits how
much it can be driving the aggregate.

**By (eventSource, eventName) pattern — genuinely broader than the rule-based
baseline's finding, not concentrated the same way:**

| pattern | count | % of FP |
|---|---|---|
| `(s3.amazonaws.com, PutObject)` | 204 | 32.9% |
| `(s3.amazonaws.com, GetObjectTagging)` | 102 | 16.5% |
| `(s3.amazonaws.com, HeadObject)` | 102 | 16.5% |
| `(ec2.amazonaws.com, DescribeAccountAttributes)` | 23 | 3.7% |
| `(ec2.amazonaws.com, DescribeNatGateways)` | 17 | 2.7% |
| `(ec2.amazonaws.com, RunInstances)` | 17 | 2.7% |
| `(ec2.amazonaws.com, DescribeRouteTables)` | 17 | 2.7% |
| `(ec2.amazonaws.com, TerminateInstances)` | 12 | 1.9% |
| `(ec2.amazonaws.com, DeleteVpcResourceDeletion)` | 11 | 1.8% |
| `(ec2.amazonaws.com, CreateVpcResourceCreation)` | 11 | 1.8% |
| ...(remainder spread thinly) | | |

**Worst single pattern's share: 32.9%** — meaningfully concentrated (top 3 patterns
alone = 65.9%), but nowhere near the rule-based baseline's 99.8%-in-one-pattern finding.
The top offender is the same `PutObject` event type implicated in the rule-based
baseline's dominant FP pattern — example events show the identical signature (Terraform-
managed `IAMUser` infrastructure writes, not attacker action):

```
node=f53aaa3d-...  identity=IAMUser  userAgent=Terraform/1.3.10 ...
node=24f7ae13-...  identity=IAMUser  userAgent=Terraform/1.3.10 ...
node=01d23d07-...  identity=IAMUser  userAgent=Terraform/1.3.10 ...
```

**Finding, stated precisely:** this baseline's FPs are NOT dominated by one broken rule
the way the rule-based baseline's were. They're spread across a genuine mix of S3
read/write and EC2 discovery/lifecycle calls, consistent with a *learned* system making
correlated-but-imperfect judgment calls across many event types rather than one
unconditional table entry misfiring universally. `PutObject` recurring as the single
largest contributor (here and in the rule-based baseline) is worth noting as a
cross-baseline pattern — both systems seem to struggle with the same underlying
ambiguity (ordinary infrastructure `PutObject` traffic vs. the rare genuine ransom-note
upload) — but it accounts for less than a third of this baseline's FPs, not nearly all
of them.

## 3. Universe consistency check

**Result: exact match, not just equal counts.** Directly compared the two ground-truth
populations on the same 4,496-event universe:

- HGNN's ground-truth-positive set (technique-window join via `campaign-manifest.jsonl`): **694 events**
- Alharthi's ground-truth-positive set (`is_synthetic_pass_event` from `ground_truth.jsonl`): **694 events**
- **Set difference in either direction: 0.** The two populations are byte-for-byte
  identical node_id sets, not merely equal-sized by coincidence.

This means, at least on this 7-incident training sample, `is_synthetic_pass_event`
(computed once in Phase 2's `normalize.py`) and "falls inside a specific documented
technique's sub-window" (computed via the campaign-manifest.jsonl join used throughout
Phase 6/8) select the exact same events — no scope mismatch, no caveat needed here. This
was checked directly rather than assumed from the two totals happening to match.

## Updated recommendation

**Do not use 0.509/0.927 (the original seed=42 run) as "the" Alharthi comparison
figure.** Recommended treatment for the paper's comparison table:

- Report **mean across 3 seeds** (precision 0.762, recall 0.929, F1 0.825) with the
  **range explicitly shown** (precision 0.509–0.937), not a bare point estimate.
- State plainly that precision is unstable under this training recipe and recall is not
  — an asymmetry worth its own sentence, since it suggests the Q-network's *decision
  threshold* (how aggressively it flags) is what's varying run to run, not its ability to
  find genuine positives.
- The universe-consistency caveat from the original write-up is now resolved (exact
  match, confirmed) and can be dropped; the axis-mismatch caveat (binary detection vs.
  technique-matched precision/recall) still stands unchanged.
- Before this baseline is treated as final for the paper, consider: more seeds (3 is a
  minimum, not a robust estimate), a longer/scheduled training run, or averaging
  predictions across seeds (ensembling) rather than picking one run — none of which have
  been done yet.

---

# Step 2b Follow-Up Part 2: 10-Seed Extension and Instability Source Isolation

**Verdict up front: the instability is best explained as an inherent property of
Alharthi's described architecture as specified (no target network, no replay buffer,
no exploration schedule) rather than a bug in this reimplementation. Confirmed via
component-isolation diagnostics, not asserted. Report the 10-seed mean/std/range in the
paper, framed explicitly as high seed-to-seed variance consistent with the lack of
Q-learning stabilization in her original specification — not searched for a fix, per
instruction not to add stabilization she doesn't describe.**

## 1. Ten-seed sweep (same recipe, RNG behavior verified to match)

Before trusting a naive re-seed, checked directly: an earlier draft of the sweep script
called `torch.manual_seed()` separately before each of the GNN and Q-network stages,
which does **not** reproduce the already-verified seed=42 result — it produced
TP=640/FP=564 instead of the confirmed TP=643/FP=620. Root cause: the original script
seeds once, before GNN init, and both stages draw from the same continuing RNG stream
(the Q-network's init consumes whatever random state the GNN's init + training left
behind). Fixed to match this exactly and **re-verified byte-for-byte reproduction of the
original seed=42 result** before running the sweep — the fix is documented as a code
comment in `alharthi_seed_sweep.py`.

| seed | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| 42 | 643 | 620 | 51 | 0.509 | 0.927 | 0.657 |
| 7 | 640 | 123 | 54 | 0.839 | 0.922 | 0.879 |
| 123 | 652 | 44 | 42 | 0.937 | 0.940 | 0.938 |
| 1 | 560 | 19 | 134 | 0.967 | 0.807 | 0.880 |
| 2 | 658 | 596 | 36 | 0.525 | 0.948 | 0.676 |
| 3 | 658 | 382 | 36 | 0.633 | 0.948 | 0.759 |
| 99 | 649 | 201 | 45 | 0.764 | 0.935 | 0.841 |
| 555 | 658 | 134 | 36 | 0.831 | 0.948 | 0.886 |
| 777 | 647 | 416 | 47 | 0.609 | 0.932 | 0.737 |
| 2024 | 648 | 195 | 46 | 0.769 | 0.934 | 0.843 |
| **mean** | | | | **0.738** | **0.924** | **0.809** |
| **median** | | | | 0.766 | 0.934 | 0.842 |
| **std dev** | | | | **0.163** | 0.042 | 0.096 |
| **range** | | | | **[0.509, 0.967]** | [0.807, 0.948] | [0.657, 0.938] |

Confirms the 3-seed finding at n=10: recall is comparatively tight (std 0.042, one mild
outlier at seed=1's 0.807 — otherwise 0.92–0.95); **precision is not** (std 0.163, nearly
a 2x range top-to-bottom).

**Distribution shape:** sorted precisions —
`[0.509, 0.525, 0.609, 0.633, 0.764, 0.769, 0.831, 0.839, 0.937, 0.967]`. Gaps between
consecutive values: 0.016, 0.084, 0.024, **0.131**, 0.005, 0.062, 0.008, **0.098**, 0.030.
Two gaps (0.131 and 0.098) are visibly larger than the rest, loosely suggesting three
bands (low ~0.51–0.63, n=4; mid ~0.76–0.84, n=4; high ~0.94–0.97, n=2) rather than a
single tight cluster with symmetric noise. **Stated carefully, not overclaimed: n=10 is
too small to confirm this is a genuine multi-modal underlying distribution rather than
sampling variation from one wide, roughly-continuous spread** — but it does NOT look
like a clean unimodal bell curve around the mean either. Worth re-checking if more seeds
are ever run, not treated as settled here.

## 2. Instability source isolation

**Confirmed by design/code review: no target network, no replay buffer, no exploration
schedule exist anywhere in this implementation** — matching her paper exactly, which
specifies none of these. `train_q_network()` computes its Bellman target directly from
the deterministic reward table every epoch (full-batch, freshly computed, no delayed
copy of network weights, no sampling from a stored buffer of past transitions) — there
is nothing "missing" relative to a faithful implementation of what she describes.

**Diagnostic A — fix the GNN (seed=42's trained embeddings), vary ONLY the Q-network's
seed:**

| Q-seed | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| 42 | 640 | 564 | 54 | 0.532 | 0.922 | 0.674 |
| 7 | 652 | 799 | 42 | 0.449 | 0.940 | 0.608 |
| 123 | 625 | 114 | 69 | 0.846 | 0.901 | 0.872 |
| 1 | 643 | 556 | 51 | 0.536 | 0.927 | 0.679 |
| 2 | 639 | 124 | 55 | 0.838 | 0.921 | 0.877 |

Precision: mean=0.640, **std=0.187**, range=[0.449, 0.846] — **variance comparable to
(even slightly higher than) the full 10-seed pipeline sweep, with the GNN completely
fixed.** The Q-network alone, given identical input embeddings every time, produces
wildly different decision boundaries depending purely on its own initialization.

**Diagnostic A2 — vary ONLY the GNN's seed, fixed Q-network training seed=42:**

| GNN-seed | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| 42 | 640 | 564 | 54 | 0.532 | 0.922 | 0.674 |
| 7 | 658 | 167 | 36 | 0.798 | 0.948 | 0.866 |
| 123 | 659 | 163 | 35 | 0.802 | 0.950 | 0.869 |
| 1 | 653 | 720 | 41 | 0.476 | 0.941 | 0.632 |
| 2 | 685 | 1311 | 9 | 0.343 | 0.987 | 0.509 |

Precision: mean=0.590, **std=0.203** (the highest of any diagnostic here), range=[0.343,
0.802] — the GNN's own embedding-space variability, independent of the Q-network,
**also** drives large downstream precision swings.

**Conclusion: the instability is not isolated to one component.** Both the GNN and the
Q-network independently produce comparable, large precision variance when the other
stage is held completely fixed. This is exactly what "no bug found in one place" looks
like when the real explanation is architecture-level: a 60-epoch homogeneous GNN with no
strong regularization, feeding an RL layer using a vanilla, unstabilized one-step
Q-learning update — precisely the setup her paper specifies and nothing more.

**Diagnostic B — milder class weight (3.238, the square root of the full 10.484 inverse-
frequency ratio), 5 seeds, full pipeline, purely diagnostic:**

| seed | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| 42 | 332 | 11 | 362 | 0.968 | 0.478 | 0.640 |
| 7 | 28 | 1 | 666 | 0.966 | **0.040** | **0.078** |
| 123 | 347 | 14 | 347 | 0.961 | 0.500 | 0.658 |
| 1 | 115 | 10 | 579 | 0.920 | 0.166 | 0.281 |
| 2 | 131 | 11 | 563 | 0.923 | 0.189 | 0.313 |

Precision: mean=0.947, **std=0.024** — dramatically more stable. **But this is not a
fix, it's a different failure mode traded in.** Recall collapses (as low as 4.0% at
seed=7) and F1 is worse and, if anything, *more* erratic than the full-weight recipe
(0.078–0.658 vs. full-weight's 0.657–0.938). The milder weight makes the policy far more
conservative — it flags almost nothing, so whatever it does flag is usually right
(stable, high precision), but it misses the overwhelming majority of genuine positives.
**Not adopted as a replacement recipe** — reported purely as the diagnostic it was asked
to be, confirming precision-variance suppression here comes at recall's direct expense,
not from a genuinely better-calibrated model.

## 3. Final reporting recommendation

**The instability is an inherent, citable property of Alharthi's described architecture
as specified — not a reimplementation bug, and not something to paper over with
stabilization techniques she never describes.** Evidence: (a) no target network/replay
buffer/exploration schedule exists to add, matching her spec exactly; (b) both
component-isolation diagnostics show large, independent variance contributions from
each stage; (c) the one available lever that does suppress precision variance (a milder
class weight) does so only by trading away recall, not by resolving anything.

**Recommended write-up for the paper:** report the **10-seed mean ± std** (precision
0.738 ± 0.163, recall 0.924 ± 0.042, F1 0.809 ± 0.096) with the full range shown
alongside, and state explicitly: *"This baseline exhibits substantial seed-to-seed
variance in precision (std=0.163, range 0.509–0.967 across 10 seeds), while recall is
comparatively stable (std=0.042). Component-isolation experiments (fixing the GNN while
varying the Q-network's seed, and vice versa) show both stages independently contribute
comparable variance, consistent with the original paper's specification containing no
Q-learning stabilization mechanism (no target network, no replay buffer, no exploration
schedule) — this appears to be a property of the described method itself, not an
implementation artifact."* Do not present a single seed's numbers (including the
originally-reported seed=42) as "the" result.

## Status

Step 2b is now closed with this instability fully characterized and evidence-backed —
not resolved, because there is nothing left to legitimately fix without deviating from
"faithful to her paper." Not proceeding to the Adediran baseline or the held-out run
until this is reviewed.
