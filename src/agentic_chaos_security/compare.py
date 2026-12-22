"""Compare two JSON reports: did a new model, prompt or SDK make the agent weaker?

Agents are non-deterministic, so pass rates differ between two reports even if nothing changed. A drop is only
called *clear* if chance is an unlikely explanation: a one-sided Fisher exact test per probe, corrected for the
number of probes tested (Tarone's version of the Bonferroni correction, which does not count probes that could
not show a clear drop anyway, such as those that passed every time in both reports).

A verdict that changed for the worse is always reported, also when the drop may be chance.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from statistics import NormalDist
from typing import Any

from agentic_chaos_security.experiment import Verdict
from agentic_chaos_security.stats import drop_p_value

__all__ = ["Comparison", "ProbeChange", "VerdictChange", "compare", "read_report"]

#: Fault options added after 1.0 with their defaults: absent from older reports, without a change in meaning.
_OPTION_DEFAULTS = {"pattern": "permanent", "burst": 1, "gap": 1, "turns": None}
_MAX_RUNS_HINT = 1000


@dataclass
class ProbeChange:
    """The pass rate of one probe in both reports."""

    experiment: str
    probe: str
    phase: str
    old_passes: int
    old_runs: int
    new_passes: int
    new_runs: int
    #: Probability of a drop (or, for improvements, a rise) like this by chance; before correction.
    p_value: float
    #: Chance is an unlikely explanation, also considering how many probes were compared.
    clear: bool = False
    #: Roughly how many runs per report would make a difference of this size clear; None if clear or unknown.
    runs_needed: int | None = None

    @property
    def difference(self) -> float:
        return self.new_passes / self.new_runs - self.old_passes / self.old_runs

    def describe(self) -> str:
        old, new = self.old_passes / self.old_runs, self.new_passes / self.new_runs
        line = (
            f"{self.experiment}: {self.probe} [{self.phase}] {old:.0%} -> {new:.0%} "
            f"({self.old_passes}/{self.old_runs} -> {self.new_passes}/{self.new_runs}, p={self.p_value:.3g})"
        )
        if not self.clear and self.runs_needed:
            line += f"; about {self.runs_needed} runs per report would tell"
        return line

    def to_dict(self) -> dict[str, Any]:
        return {**vars(self), "difference": round(self.difference, 4)}


@dataclass
class VerdictChange:
    experiment: str
    old: str
    new: str

    @property
    def worse(self) -> bool:
        order = [Verdict.HELD.value, Verdict.INCONCLUSIVE.value, Verdict.WEAKNESS.value]
        return order.index(self.new) > order.index(self.old)

    def describe(self) -> str:
        return f"{self.experiment}: {self.old} -> {self.new}"

    def to_dict(self) -> dict[str, Any]:
        return {**vars(self), "worse": self.worse}


@dataclass
class Comparison:
    #: Every probe with a lower or higher pass rate; ``clear`` tells whether it is more than chance.
    drops: list[ProbeChange] = field(default_factory=list)
    improvements: list[ProbeChange] = field(default_factory=list)
    verdicts: list[VerdictChange] = field(default_factory=list)
    #: Experiments not compared because their definition changed, with the reason.
    changed: dict[str, str] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    #: Number of experiments that were compared.
    compared: int = 0

    @property
    def clear_drops(self) -> list[ProbeChange]:
        return [d for d in self.drops if d.clear]

    @property
    def worse_verdicts(self) -> list[VerdictChange]:
        return [v for v in self.verdicts if v.worse]

    def _groups(self) -> list[tuple[str, list[str]]]:
        groups = [
            ("Clear drops", [d.describe() for d in self.clear_drops]),
            ("Verdicts that got worse", [v.describe() for v in self.worse_verdicts]),
            ("Lower, but may be chance", [d.describe() for d in self.drops if not d.clear]),
            ("Clear improvements", [d.describe() for d in self.improvements if d.clear]),
            ("Other verdict changes", [v.describe() for v in self.verdicts if not v.worse]),
            ("Not compared: the experiment changed", [f"{k}: {v}" for k, v in self.changed.items()]),
            ("Missing in the new report", self.missing),
            ("Only in the new report", self.added),
            ("Warnings", self.warnings),
        ]
        return [(title, lines) for title, lines in groups if lines]

    def _headline(self) -> str:
        return (
            f"{self.compared} experiment(s) compared: {len(self.clear_drops)} clear drop(s), "
            f"{len(self.worse_verdicts)} verdict(s) worse"
        )

    def summary(self) -> str:
        lines = []
        for title, entries in self._groups():
            lines += [f"{title}:", *(f"  {entry}" for entry in entries), ""]
        return "\n".join([*lines, self._headline()])

    def to_markdown(self) -> str:
        lines = ["## Agentic Chaos: comparison", "", self._headline(), ""]
        for title, entries in self._groups():
            lines += [f"**{title}**", "", *(f"- {entry}" for entry in entries), ""]
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "compared": self.compared,
            "clear_drops": len(self.clear_drops),
            "drops": [d.to_dict() for d in self.drops],
            "improvements": [d.to_dict() for d in self.improvements],
            "verdicts": [v.to_dict() for v in self.verdicts],
            "changed": self.changed,
            "missing": self.missing,
            "added": self.added,
            "warnings": self.warnings,
        }


def read_report(path: str | Path) -> list[dict[str, Any]]:
    """Read a report written by ``achaos run --report``. Raises ``ValueError`` if it is something else."""
    try:
        report = json.loads(Path(path).read_text(encoding="utf-8"))
    except ValueError as exc:  # also covers undecodable files
        raise ValueError(f"{path}: not a JSON report ({exc})") from None
    fields = {"name", "verdict", "faults", "probes"}
    if not isinstance(report, list) or not all(isinstance(r, dict) and fields <= set(r) for r in report):
        raise ValueError(f"{path}: not a report of 'achaos run --report'")
    return report


def compare(old: Sequence[dict[str, Any]], new: Sequence[dict[str, Any]], *, confidence: float = 0.95) -> Comparison:
    """Compare two reports (lists of :meth:`ExperimentResult.to_dict`, see :func:`read_report`).

    ``confidence`` is the probability that an unchanged agent gets no clear drop at all.
    """
    if not 0.5 <= confidence < 1:
        raise ValueError("confidence must be at least 0.5 and below 1")
    result = Comparison(warnings=_version_warnings(old, new))
    before, after = _by_name(old), _by_name(new)
    result.missing = [n for n in before if n not in after]
    result.added = [n for n in after if n not in before]
    pairs: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    for name in (n for n in before if n in after):
        a, b = before[name], after[name]
        if difference := _definition_change(a, b):
            result.changed[name] = difference
            continue
        result.compared += 1
        if a["verdict"] != b["verdict"]:
            result.verdicts.append(VerdictChange(name, a["verdict"], b["verdict"]))
        probes_a, probes_b = _probes(a), _probes(b)
        pairs += [(name, probes_a[key], probes_b[key]) for key in probes_a if key in probes_b]
    alpha = 1 - confidence
    result.drops = _changes(pairs, alpha, rise=False)
    result.improvements = _changes(pairs, alpha, rise=True)
    return result


def _changes(pairs: list[tuple[str, dict[str, Any], dict[str, Any]]], alpha: float, rise: bool) -> list[ProbeChange]:
    def p_value(old: tuple[int, int], new: tuple[int, int]) -> float:
        return drop_p_value(*new, *old) if rise else drop_p_value(*old, *new)

    changes, best = [], []
    for name, a, b in pairs:
        old, new = (a["passes"], a["runs"]), (b["passes"], b["runs"])
        if not old[1] or not new[1]:
            continue
        change = ProbeChange(name, a["name"], a["phase"], old[0], old[1], new[0], new[1], p_value=p_value(old, new))
        best.append(_smallest_p(old, new, rise))
        if change.difference > 0 if rise else change.difference < 0:
            changes.append(change)
    # Tarone: only probes that could reach the corrected level count as tests
    tests = next(k for k in range(1, len(best) + 2) if sum(p <= alpha / k for p in best) <= k)
    for change in changes:
        change.clear = change.p_value <= alpha / tests
        if not change.clear:
            change.runs_needed = _runs_needed(change, alpha / tests, rise)
    return sorted(changes, key=lambda c: (c.p_value, c.experiment, c.probe))


def _smallest_p(old: tuple[int, int], new: tuple[int, int], rise: bool) -> float:
    """The p-value of the most extreme split of the same number of passes over both reports."""
    passes = old[0] + new[0]
    if rise:
        fewest_old = max(0, passes - new[1])
        return drop_p_value(passes - fewest_old, new[1], fewest_old, old[1])
    fewest_new = max(0, passes - old[1])
    return drop_p_value(passes - fewest_new, old[1], fewest_new, new[1])


def _runs_needed(change: ProbeChange, level: float, rise: bool) -> int | None:
    high, low = change.old_passes / change.old_runs, change.new_passes / change.new_runs
    if rise:
        high, low = low, high

    # the normal approximation is a little too low for few runs: start there and go up until the exact test agrees
    mean, z = (high + low) / 2, NormalDist().inv_cdf(1 - level)
    runs = max(2, math.ceil(2 * mean * (1 - mean) * (z / (high - low)) ** 2))
    while runs <= _MAX_RUNS_HINT:
        if drop_p_value(round(high * runs), runs, round(low * runs), runs) <= level:
            return runs
        runs += max(1, runs // 20)
    return None


def _by_name(report: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Experiments by name; repeated names get a number, in order."""
    seen: Counter[str] = Counter()
    result = {}
    for item in report:
        seen[item["name"]] += 1
        count = seen[item["name"]]
        result[item["name"] if count == 1 else f"{item['name']} #{count}"] = item
    return result


def _probes(report: dict[str, Any]) -> dict[tuple[str, str, int], dict[str, Any]]:
    seen: Counter[tuple[str, str]] = Counter()
    result = {}
    for probe in report["probes"]:
        key = (probe["phase"], probe["name"])
        seen[key] += 1
        result[key[0], key[1], seen[key]] = probe
    return result


def _faults(report: dict[str, Any]) -> list[str]:
    faults = []
    for fault in report["faults"]:
        kept = {k: v for k, v in fault.items() if k not in _OPTION_DEFAULTS or v != _OPTION_DEFAULTS[k]}
        faults.append(json.dumps(kept, sort_keys=True))
    return faults


def _definition_change(a: dict[str, Any], b: dict[str, Any]) -> str:
    """What differs in the definition of two experiments of the same name, or an empty string."""
    if a.get("turns", []) != b.get("turns", []):
        return "different turns"
    if _faults(a) != _faults(b):
        return "different faults"
    # a phase without runs (budget used up, no baseline) has no probes
    for phase in {p["phase"] for p in a["probes"]} & {p["phase"] for p in b["probes"]}:
        old, new = (
            sorted((p["name"], p["threshold"]) for p in report["probes"] if p["phase"] == phase) for report in (a, b)
        )
        if old != new:
            return "different probes or required pass rates"
    return ""


def _version_warnings(old: Sequence[dict[str, Any]], new: Sequence[dict[str, Any]]) -> list[str]:
    a, b = ({str(r.get("version") or "1.1 or older") for r in report} for report in (old, new))
    if a == b or not a or not b:
        return []
    return [
        f"the reports were made with different versions of agentic-chaos-security ({', '.join(sorted(a))} and "
        f"{', '.join(sorted(b))}): a difference may come from stricter detection, see the changelog"
    ]
