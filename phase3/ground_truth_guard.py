"""
ground_truth_guard.py -- reusable I/O guard for scripts that need
controlled access to sensitive ForensIQ artifacts.

Generalizes the enforcement pattern used in build_graph.py's
ground-truth boundary (which hard-blocks BOTH ground_truth.jsonl and
campaign-manifest.jsonl unconditionally) to support the common Phase 4+
case: a label-join script that legitimately needs ground_truth.jsonl, but
must still hard-fail on campaign-manifest.jsonl or any other file this
guard is told to protect. The allowlist is explicit and per-instance --
nothing is allowed by default.

Usage:
    from ground_truth_guard import GroundTruthGuard

    # A future Phase 4 label-join script: allowed to read
    # ground_truth.jsonl, but campaign-manifest.jsonl (or anything else
    # matched by SENSITIVE_FILENAMES) still raises.
    with GroundTruthGuard(allow=["ground_truth.jsonl"]):
        with open(r"D:\\forensiq\\phase2\\normalized\\ground_truth.jsonl") as f:
            labels = [line for line in f]          # OK, allowlisted

        with open(r"D:\\forensiq\\phase1\\campaign-manifest.jsonl") as f:
            ...                                      # raises RuntimeError

    # Outside the `with` block, builtins.open is restored to normal --
    # the guard does not leak into unrelated code.

A script that must NEVER touch either file (e.g. a graph-construction
script) should use GroundTruthGuard() with no arguments -- see
build_graph.py, which implements this same pattern inline rather than
importing this module, so the boundary is visible in that file without an
external dependency.
"""

import builtins

SENSITIVE_FILENAMES = ("ground_truth.jsonl", "campaign-manifest.jsonl")


class GroundTruthGuard:
    """Context manager that wraps builtins.open for its duration, raising
    RuntimeError on any attempt to open a file whose name matches one of
    SENSITIVE_FILENAMES, unless that filename was explicitly passed in
    `allow`. Restores the original builtins.open on exit, including on
    exception, so the guard never leaks outside its `with` block."""

    def __init__(self, allow=None, sensitive_filenames=SENSITIVE_FILENAMES):
        allow = allow or []
        unknown = set(allow) - set(sensitive_filenames)
        if unknown:
            raise ValueError(
                f"allow={sorted(unknown)} not in sensitive_filenames="
                f"{sensitive_filenames}. This guard only allowlists files it "
                f"otherwise protects -- allowing an unrecognized name is "
                f"almost certainly a typo, not an intended exception."
            )
        self._allow = set(allow)
        self._sensitive = tuple(sensitive_filenames)
        self._real_open = None

    def _guarded_open(self, file, *args, **kwargs):
        fname = str(file)
        for forbidden in self._sensitive:
            if forbidden in fname and forbidden not in self._allow:
                raise RuntimeError(
                    f"GROUND TRUTH BOUNDARY VIOLATION: attempted to open "
                    f"'{fname}', which matches protected filename "
                    f"'{forbidden}' and is not in this guard's allowlist "
                    f"({sorted(self._allow) or 'none'}). If this script has "
                    f"a legitimate reason to read this file, pass it "
                    f"explicitly via GroundTruthGuard(allow=[...])."
                )
        return self._real_open(file, *args, **kwargs)

    def __enter__(self):
        self._real_open = builtins.open
        builtins.open = self._guarded_open
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        builtins.open = self._real_open
        self._real_open = None
        return False
