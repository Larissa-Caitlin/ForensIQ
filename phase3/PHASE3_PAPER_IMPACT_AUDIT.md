# Phase 3 Paper Impact Audit — Superseded Edge/Node Counts

**Status: blocked — no paper draft files were located.**

## Search performed

Searched for IEEE template working files (`.tex`, `.docx`) and anything named with
`paper`, `manuscript`, `IEMCON`, `IEEE`, `draft`, or `Sathyabama`, in:

- `D:\forensiq\` and all subdirectories (29,870 files total — CloudTrail logs, `venv`,
  and Phase 1/2/3 pipeline artifacts only; nothing paper-related)
- `C:\Users\Larissa Naomi\Documents`
- `C:\Users\Larissa Naomi\Desktop`
- `C:\Users\Larissa Naomi\OneDrive`

**Result: zero matches in any of these locations.** No `.tex`, `.docx`, or
similarly-named file exists anywhere I can search. Per the standing project rule that
project files live in `D:\forensiq`, I expected the paper draft there; it isn't.

## Why I'm reporting this instead of guessing

The task asked me to locate wherever "Sections III, IV, Table I, and Fig. 3 content
currently live" and audit it for superseded numbers. I can't audit content I can't find,
and I don't want to guess at a location and either fabricate findings or silently skip
the audit. Two likely explanations, in order of likelihood:

1. The draft is being authored somewhere I have no filesystem access to (Overleaf,
   Google Docs, a different machine) — in which case no local search will ever find it,
   and the audit needs to happen wherever that is, by whatever means you use to edit it.
2. It exists locally but outside the three locations searched (a different drive, a
   OneDrive folder under a different sync path, etc.) — in which case pointing me at
   the actual path lets me complete this immediately.

## What I can tell you now regardless of location

For when the audit does run, here is the exact correction table it will need to apply —
already established and verified in this session, restated here so it's ready:

| Metric | Old (Phase 2 reported) | New (post-Phase-3-dedup) | Change |
|---|---|---|---|
| API Action node count | 32,819 | **32,812** | 7 CloudTrail duplicate-delivery artifacts removed |
| TARGETS edge count | 26,364 | **14,080** | 12,284 redundant edges removed |
| BELONGS_TO edge count | 1,580 | **452** | 1,128 redundant edges removed |
| PERFORMED_BY edge count | 27,482 | **27,481** | 1 redundant edge removed |
| ISSUED_IN edge count | 1,546 | 1,546 | unchanged |
| CREATES edge count | 44 | 44 | unchanged |
| NEXT edge count | 1,128 | 1,128 | unchanged |
| Total edge count | 58,144 | **44,731** | sum of the above |

Any paper location where these six numbers (or the 58,144 total) appear as a **locked,
finalized value** (a results table, a stated dataset-description sentence, a figure
caption with a hardcoded count) needs correcting. Any location that already frames the
number as a placeholder or target — e.g. the already-known `IV.A [K]` API-Action-count
placeholder mentioned in your task, or similar bracketed/TBD markers — does not need
correcting on this pass, since it was never asserting these now-superseded values as
fact in the first place.

## Next step

Point me at the actual file (path, or if it's in a cloud tool, tell me how you'd like
to handle it) and I'll run this audit properly: locate every occurrence of these six
numbers plus 58,144, classify each as locked-value-needing-correction vs.
already-a-placeholder, and report exact section/subsection/paragraph locations — without
editing the paper itself, per the original instruction.
