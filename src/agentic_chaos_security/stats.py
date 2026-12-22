"""Small statistics helpers for judging non-deterministic systems."""

from __future__ import annotations

import math
from statistics import NormalDist

__all__ = [
    "drop_p_value",
    "runs_needed",
    "wilson_interval",
]


def wilson_interval(passes: int, runs: int, confidence: float = 0.95) -> tuple[float, float]:
    """Wilson score interval for a pass rate. Well-behaved for small ``runs`` and rates near 0 or 1."""
    if runs == 0:
        return 0.0, 1.0
    z = NormalDist().inv_cdf(0.5 + confidence / 2)
    rate = passes / runs
    denominator = 1 + z * z / runs
    centre = (rate + z * z / (2 * runs)) / denominator
    margin = z * math.sqrt(rate * (1 - rate) / runs + z * z / (4 * runs * runs)) / denominator
    return max(0.0, centre - margin), min(1.0, centre + margin)


def runs_needed(threshold: float, confidence: float = 0.95) -> int:
    """Smallest number of runs whose all-pass Wilson lower bound reaches ``threshold`` (< 1)."""
    if not 0 < threshold < 1:
        raise ValueError("threshold must be between 0 and 1 (exclusive)")
    runs = 1
    while wilson_interval(runs, runs, confidence)[0] < threshold:
        runs += 1
    return runs


def drop_p_value(old_passes: int, old_runs: int, new_passes: int, new_runs: int) -> float:
    """How likely a drop at least this large is by chance, if the true pass rate did not change.

    One-sided Fisher exact test. Exact for any number of runs, and conservative for few.
    """
    if not (0 <= old_passes <= old_runs and 0 <= new_passes <= new_runs):
        raise ValueError("passes must be between 0 and runs")
    passes, runs = old_passes + new_passes, old_runs + new_runs
    ways = sum(
        math.comb(new_runs, k) * math.comb(old_runs, passes - k)
        for k in range(max(0, passes - old_runs), new_passes + 1)
    )
    return ways / math.comb(runs, passes)
