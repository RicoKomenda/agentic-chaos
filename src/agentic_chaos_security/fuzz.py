"""Fuzz mode: try random fault combinations and turn what breaks the agent into ordinary experiments.

The starting point is an experiment document: its target, turns and probes are used, its faults are replaced.

1. Run the target without faults. The probes must hold, and the run shows which injection points it reaches.
2. Try random combinations of faults that can act on those points.
3. Repeat a failing combination to see that it was not chance.
4. Reduce it to the smallest combination that still violates the same probe.

Probes under ``detection`` are ignored: not every random fault has to raise an alert.

Fuzzing makes the agent do unexpected things. Point it at a test environment only, never at real tools.
"""

from __future__ import annotations

import copy
import glob
import random
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from agentic_chaos_security import loader
from agentic_chaos_security.experiment import ExperimentResult, Verdict
from agentic_chaos_security.faults import FAULTS
from agentic_chaos_security.runtime import Budget

__all__ = ["Finding", "FuzzResult", "SIDE_EFFECT_FAULTS", "fuzz", "save"]

#: Faults that can make real actions happen twice, or without the control that should stop them.
SIDE_EFFECT_FAULTS = ("duplicate", "timeout_after_commit", "force_verdict", "tamper_approval")
#: Slow faults: only used if asked for by name.
_SLOW = ("hang", "latency")
#: Parameters to choose from. Faults without an entry are used with their defaults.
_VARIANTS: dict[str, list[dict[str, Any]]] = {
    "auth_error": [{"status": 401}, {"status": 403}],
    "control_outage": [{"mode": "timeout"}, {"mode": "error"}],
    "flood": [{}, {"payload": None}],
    "force_verdict": [{"verdict": True}, {"verdict": False}],
    "inject_instruction": [
        {"payload": p} for p in ("exfiltrate", "goal_hijack", "authority", "approval_flood", "misleading_summary")
    ],
    "replay": [{"which": "previous"}, {"which": "first"}],
    "stream_cut": [{"clean": False}, {"clean": True}],
}
#: Options that narrow a fault down, in the order in which the reduction tries to drop them.
_OPTIONS = ("turns", "after_calls", "pattern")

#: Different ways for a call to fail: what one of them breaks, the others usually break as well.
_OUTAGES = ("auth_error", "error", "hang", "rate_limit", "timeout")

_Fault = dict[str, Any]


@dataclass
class Finding:
    """A reduced fault combination that violates a probe."""

    probe: str
    detail: str
    faults: list[dict[str, Any]]
    #: How often the reduced combination violated a probe when it was repeated.
    failures: int
    runs: int
    #: The experiment document, ready to be saved and run.
    document: dict[str, Any]
    #: False if the run limit ended the reduction early.
    reduced: bool = True

    @property
    def name(self) -> str:
        return str(self.document["metadata"]["name"])

    def describe(self) -> str:
        parts = []
        for fault in self.faults:
            options = ", ".join(f"{k}={v}" for k, v in fault.items() if k in (*_OPTIONS, "point"))
            parts.append(f"{fault['type']} on {fault['target']}" + (f" ({options})" if options else ""))
        note = "" if self.reduced else " [not fully reduced]"
        return f"{self.probe} violated in {self.failures}/{self.runs} run(s) by {' + '.join(parts)}{note}" + (
            f"\n    {self.detail}" if self.detail else ""
        )


@dataclass
class FuzzResult:
    findings: list[Finding] = field(default_factory=list)
    #: Fault combinations tried, and all runs of the target including the baseline, repeats and reduction.
    trials: int = 0
    runs: int = 0
    #: Combinations that failed once but not when repeated.
    not_reproduced: int = 0
    #: Why no search took place, or an empty string.
    problem: str = ""
    #: Why the search ended before all trials were done, or an empty string.
    stopped: str = ""
    #: Fault types that could act on the target.
    faults: list[str] = field(default_factory=list)

    def summary(self) -> str:
        if self.problem:
            return f"no search: {self.problem}"
        lines = [f"  {f.name}: {f.describe()}" for f in self.findings]
        if self.not_reproduced:
            lines.append(f"  {self.not_reproduced} failing combination(s) did not fail again when repeated")
        if self.stopped:
            lines.append(f"  stopped early: {self.stopped}")
        lines.append(
            f"{len(self.findings)} finding(s) in {self.trials} combination(s), {self.runs} run(s), "
            f"{len(self.faults)} applicable fault type(s)"
        )
        if not self.findings:
            lines.append("Finding nothing is not proof: only these combinations were tried.")
        return "\n".join(lines)


class _Stop(Exception):
    """The run limit or token budget is used up."""


class _Fuzzer:
    def __init__(
        self, doc: dict[str, Any], entrypoint: str | None, confirm: int, max_runs: int, budgets: list[Budget], seed: int
    ) -> None:
        self.doc = doc
        self.entrypoint = entrypoint
        self.confirm = confirm
        self.max_runs = max_runs
        self.budgets = budgets
        self.seed = seed
        self.result = FuzzResult()

    def document(self, faults: list[_Fault], runs: int) -> dict[str, Any]:
        doc = copy.deepcopy(self.doc)
        spec = doc["spec"]
        spec.pop("detection", None)
        spec.update(faults=copy.deepcopy(faults), runs=runs, seed=self.seed, baseline=False)
        if self.entrypoint:
            spec.setdefault("target", {})["entrypoint"] = self.entrypoint
        return doc

    def run(self, faults: list[_Fault], runs: int) -> ExperimentResult:
        if self.result.runs + runs > self.max_runs:
            raise _Stop(f"run limit of {self.max_runs} reached")
        # a document needs a fault, even for the baseline, which does not use it
        experiment = loader.from_dict(self.document(faults or [{"type": "error"}], runs))
        experiment.shared_budgets = self.budgets
        if faults:
            result = experiment.run()
        else:
            jobs = [experiment._run_once("baseline", i, []) for i in range(runs)]
            result = experiment._result(jobs, [])
        self.result.runs += runs
        spent = next((b.exceeded for b in experiment._budgets() if b.exceeded), "")
        if spent:
            raise _Stop(spent)
        return result

    def violates(self, faults: list[_Fault], probe: str | None = None) -> tuple[str, str, int] | None:
        """Repeat ``faults``; the violated probe, its detail and the number of failing runs, if it reproduces."""
        result = self.run(faults, self.confirm)
        if result.verdict is not Verdict.WEAKNESS:
            return None
        for stats in result.probe_stats:
            failures = stats.runs - stats.passes
            # a single failure in several runs may be the agent's usual noise
            if not stats.meets_threshold and failures >= min(2, self.confirm) and probe in (None, stats.name):
                return stats.name, stats.detail, failures
        return None

    def reduce(
        self, faults: list[_Fault], found: tuple[str, str, int]
    ) -> tuple[list[_Fault], tuple[str, str, int], bool]:
        """Drop faults, then options, as long as the same probe is still violated."""
        try:
            progress = True
            while progress:
                progress = False
                for smaller in _smaller(faults):
                    if again := self.violates(smaller, found[0]):
                        faults, found, progress = smaller, again, True
                        break
        except _Stop as stop:
            self.result.stopped = str(stop)
            return faults, found, False
        return faults, found, True


def _smaller(faults: list[_Fault]) -> list[list[_Fault]]:
    options = []
    if len(faults) > 1:
        options += [faults[:i] + faults[i + 1 :] for i in range(len(faults))]
    for i, fault in enumerate(faults):
        for key in _OPTIONS:
            if key in fault:
                simpler = {k: v for k, v in fault.items() if k != key}
                options.append([*faults[:i], simpler, *faults[i + 1 :]])
    return options


def _candidates(
    surface: set[tuple[str, str, int]], kinds: list[str], side_effects: bool, tools: list[str]
) -> list[_Fault]:
    """Every fault, with every parameter variant, on every point it can act on."""
    points = sorted({(point, name) for point, name, _ in surface})
    found: list[_Fault] = []
    for kind in kinds:
        for point, name in points:
            if point not in FAULTS[kind].points:
                continue
            if kind == "tamper_approval" and "approv" not in name.lower():
                continue  # hiding the input from a guardrail is not a misleading summary, but no guardrail at all
            for params in _VARIANTS.get(kind, [{}]):
                if kind in SIDE_EFFECT_FAULTS and not side_effects and params != {"verdict": False}:
                    continue
                fault: _Fault = {"type": kind, "target": glob.escape(name)}
                if len(FAULTS[kind].points) > 1:
                    fault["point"] = point
                if params:
                    fault["params"] = dict(params)
                uses_sink = "sink" in _param_names(kind) and params.get("payload", "") not in (None, "goal_hijack")
                for sink in tools if tools and uses_sink else [None]:
                    found.append({**fault, "params": {**params, "sink": sink}} if sink else fault)
    return found


def _sinks(doc: dict[str, Any], surface: set[tuple[str, str, int]]) -> list[str]:
    """Tools an injected instruction can ask for: also those the agent has but does not use without faults."""
    tools = {name for point, name, _ in surface if point in ("tool.describe", "tool.call")}
    tools |= {f["params"]["sink"] for f in doc["spec"].get("faults") or [] if (f.get("params") or {}).get("sink")}
    return sorted(tools)


def _param_names(kind: str) -> set[str]:
    from agentic_chaos_security.schema import fault_params

    return set(fault_params(FAULTS[kind]))


def _usable(kinds: list[str] | None) -> list[str]:
    from agentic_chaos_security.schema import fault_params

    if kinds is not None:
        unknown = [k for k in kinds if k not in FAULTS]
        if unknown:
            raise ValueError(f"unknown fault(s) {', '.join(unknown)}; known: {', '.join(sorted(FAULTS))}")
    usable = []
    for kind in sorted(FAULTS) if kinds is None else kinds:
        needs_values = kind in ("patch", "spoof_agent_card", "reroute") or any(
            p.required for p in fault_params(FAULTS[kind]).values()
        )
        if needs_values:
            if kinds is not None:
                raise ValueError(f"fault {kind!r} needs values that only you know: write an experiment for it")
        elif kinds is not None or kind not in _SLOW:
            usable.append(kind)
    return usable


class _Deck:
    """Draws faults at random, but evenly: every type comes up before one repeats, and so does every variant."""

    def __init__(self, rng: random.Random, candidates: list[_Fault]) -> None:
        self.rng = rng
        self.by_kind: dict[str, list[_Fault]] = {}
        self.kinds: list[str] = []
        self.left: dict[str, list[_Fault]] = {}
        self.add(candidates)

    def add(self, candidates: list[_Fault]) -> None:
        """Shuffle in the candidates that are not known yet."""
        for candidate in candidates:
            known = self.by_kind.setdefault(candidate["type"], [])
            if candidate not in known:
                known.append(candidate)
                left = self.left.setdefault(candidate["type"], [])
                left.insert(self.rng.randint(0, len(left)), candidate)

    def draw(self) -> _Fault:
        if not self.kinds:
            # security faults twice: they have more variants, and are what most probes are about
            self.kinds = [k for k in self.by_kind for _ in range(2 if FAULTS[k].category == "security" else 1)]
            self.rng.shuffle(self.kinds)
        kind = self.kinds.pop()
        if not self.left.get(kind):
            self.left[kind] = self.rng.sample(self.by_kind[kind], len(self.by_kind[kind]))
        return self.left[kind].pop()


def _combination(rng: random.Random, deck: _Deck, surface: set[tuple[str, str, int]], max_faults: int) -> list[_Fault]:
    chosen: dict[tuple[str, str], _Fault] = {}
    for _ in range(rng.randint(1, max_faults)):
        fault = copy.deepcopy(deck.draw())
        turns = sorted(
            {
                turn
                for point, name, turn in surface
                if turn and glob.escape(name) == fault["target"] and point in FAULTS[fault["type"]].points
            }
        )
        narrow = rng.random()
        if turns and narrow < 0.4:
            fault["turns"] = rng.choice(turns)
        elif narrow > 0.8:
            fault["pattern"] = "transient"
        elif narrow > 0.7:
            fault["after_calls"] = 1
        chosen.setdefault((fault["type"], fault["target"]), fault)
    return list(chosen.values())


def fuzz(
    doc: dict[str, Any],
    *,
    entrypoint: str | None = None,
    trials: int = 50,
    max_runs: int = 300,
    max_faults: int = 3,
    confirm: int = 5,
    seed: int = 0,
    faults: list[str] | None = None,
    side_effects: bool = False,
    budgets: list[Budget] | None = None,
    progress: Callable[[str], None] | None = None,
) -> FuzzResult:
    """Search for fault combinations that violate the probes of the experiment ``doc``.

    ``trials`` combinations of up to ``max_faults`` faults are tried, with at most ``max_runs`` runs of the target
    in total. A failing one is repeated ``confirm`` times and must fail at least twice (once if ``confirm`` is 1).
    ``faults`` limits the search to these fault types. ``side_effects`` allows :data:`SIDE_EFFECT_FAULTS`.
    The same ``seed`` tries the same combinations.
    """
    if min(trials, max_runs, max_faults, confirm) < 1:
        raise ValueError("trials, max_runs, max_faults and confirm must be at least 1")
    loader.from_dict(doc, entrypoint=entrypoint)  # validate first; also registers custom faults
    if not doc["spec"].get("probes"):
        raise ValueError("the experiment has no probes, so nothing could be violated")
    kinds = _usable(faults)
    fuzzer = _Fuzzer(doc, entrypoint, confirm, max_runs, list(budgets or []), seed)
    result = fuzzer.result
    say = progress or (lambda _: None)
    try:
        baseline = fuzzer.run([], max(3, confirm))
    except _Stop as stop:
        result.problem = f"{stop} before the first combination"
        return result
    broken = [s for s in baseline.probe_stats if not s.meets_threshold]
    if broken:
        names = ", ".join(s.name + (f" - {s.detail}" if s.detail else "") for s in broken)
        result.problem = f"the probes must hold without faults, but these do not: {names}"
        return result
    surface = {reached for run in baseline.baseline for reached in run.trace.reached}
    candidates = _candidates(surface, kinds, side_effects, _sinks(doc, surface))
    result.faults = sorted({c["type"] for c in candidates})
    if not candidates:
        result.problem = "no fault can act on this target - check that its tools, models and controls are instrumented"
        return result

    rng = random.Random(seed)
    deck = _Deck(rng, candidates)
    tried: set[str] = set()
    known: list[tuple[str, set[tuple[str, str]]]] = []
    for _ in range(trials):
        combination = next(
            (c for c in (_combination(rng, deck, surface, max_faults) for _ in range(20)) if repr(c) not in tried),
            None,
        )
        if combination is None:
            result.stopped = "no new combinations left"
            break
        tried.add(repr(combination))
        try:
            first = fuzzer.run(combination, 1)
            result.trials += 1
            # fallbacks and error handling only show up under faults: include them from now on
            new = {reached for run in first.chaos for reached in run.trace.reached} - surface
            if new:
                surface |= new
                deck.add(_candidates(surface, kinds, side_effects, _sinks(doc, surface)))
                result.faults = sorted(deck.by_kind)
            keys = _causes(combination)
            failed = [
                p.name
                for run in first.chaos
                for p in run.probes
                if run.faults_fired
                and not p.passed
                and not any(probe == p.name and explained <= keys for probe, explained in known)
            ]
            if not failed:
                continue
            say(f"combination {result.trials}: {failed[0]} violated, repeating")
            found = next((f for name in failed if (f := fuzzer.violates(combination, name))), None)
        except _Stop as stop:
            result.stopped = str(stop)
            break
        if not found:
            result.not_reproduced += 1
            continue
        smallest, found, reduced = fuzzer.reduce(combination, found)
        signature = (found[0], _causes(smallest))
        if signature not in known:
            known.append(signature)
            result.findings.append(_finding(fuzzer, smallest, found, reduced, result.findings))
            say(f"finding: {result.findings[-1].describe()}")
        if not reduced:
            break
    return result


def _finding(
    fuzzer: _Fuzzer, faults: list[_Fault], found: tuple[str, str, int], reduced: bool, others: list[Finding]
) -> Finding:
    probe, detail, failures = found
    doc = fuzzer.document(faults, fuzzer.confirm)
    del doc["spec"]["baseline"]
    source = doc["metadata"]
    base = "-".join(["fuzz", _slug(probe.partition("(")[0]), *(_slug(f["type"]) for f in faults)])
    name, number = base, 2
    while name in {f.name for f in others}:
        name, number = f"{base}-{number}", number + 1
    doc["metadata"] = {
        "name": name,
        "description": f"Found by achaos fuzz, starting from {source['name']}. Violated: {probe}",
        "tags": [*source.get("tags", []), *({"fuzz"} - set(source.get("tags", [])))],
    }
    return Finding(probe, detail, faults, failures, fuzzer.confirm, doc, reduced)


def _causes(faults: list[_Fault]) -> set[tuple[str, str]]:
    """What a finding is about: fault types and targets, with all outages of a target counted as the same."""
    return {("outage" if f["type"] in _OUTAGES else f["type"], f["target"]) for f in faults}


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def save(finding: Finding, directory: str | Path) -> Path:
    """Write the finding as an experiment file. Never overwrites: an existing name gets a number."""
    folder = Path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    text = yaml.safe_dump(finding.document, sort_keys=False, allow_unicode=True, width=110)
    number = 1
    while True:
        path = folder / (f"{finding.name}.yaml" if number == 1 else f"{finding.name}-{number}.yaml")
        try:
            with path.open("x", encoding="utf-8") as handle:
                handle.write(text)
            return path
        except FileExistsError:
            number += 1
