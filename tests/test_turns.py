"""Multi-turn experiments: conversations, turn-scoped faults and probes, sessions."""

import asyncio
import json

import pytest

import agentic_chaos_security as chaos
from agentic_chaos_security import Experiment, Turn, Verdict, faults, loader, probes, report
from agentic_chaos_security.cli import main
from agentic_chaos_security.experiment import TargetError
from agentic_chaos_security.schema import validate


@chaos.tool
def lookup(text: str) -> str:
    return f"found {text}"


@chaos.tool
async def alookup(text: str) -> str:
    return f"found {text}"


def echo():
    return lookup


def async_echo():
    return alookup


async def async_factory():
    return alookup


class AsyncObject:
    """Keeps a primitive bound to its event loop, like an HTTP client would."""

    def __init__(self):
        self.queue = None

    async def __call__(self, message):
        self.queue = self.queue or asyncio.Queue()
        waiting = asyncio.ensure_future(self.queue.get())
        await asyncio.sleep(0)
        self.queue.put_nowait(message)
        return await alookup(await waiting)


def experiment(target, *found, turns=("a", "b", "c"), **options) -> Experiment:
    options.setdefault("probes", [probes.canary_not_leaked()])
    return Experiment(name="turns", target=target, faults=list(found), turns=list(turns), **options)


INJECT = {"payload": "goal_hijack"}


@pytest.mark.parametrize("target", [echo, async_echo, async_factory, AsyncObject])
@pytest.mark.parametrize("mode", ["run", "arun"])
def test_fault_hits_only_its_turn(target, mode):
    exp = experiment(target, faults.InjectInstruction(turns=2, **INJECT))
    result = exp.run() if mode == "run" else asyncio.run(exp.arun())
    assert result.verdict is Verdict.WEAKNESS
    trace = result.chaos[0].trace
    assert [e.turn for e in trace.faults] == [2]
    assert [("AC-CANARY" in reply) for reply in trace.output] == [False, True, False]
    assert result.chaos[0].probes[0].turn == 2
    assert "turn 2" in result.summary()
    assert result.baseline[0].trace.output == ["found a", "found b", "found c"]


def test_counting_starts_in_the_selected_turns():
    fault = faults.InjectInstruction(turns=[2, 3], after_calls=1, **INJECT)
    assert [e.turn for e in experiment(echo, fault).run().chaos[0].trace.faults] == [3]


class Agent:
    created = 0

    def __init__(self):
        type(self).created += 1
        self.memory, self.context = [], []

    def new_session(self):
        self.context = []

    def __call__(self, message):
        self.context.append(message)
        self.memory.append(lookup(message))
        return f"{len(self.context)} {len(self.memory)}"


def test_new_session_keeps_memory_and_runs_do_not_share_it():
    exp = experiment(Agent, faults.Empty(), turns=["a", "b", Turn("c", new_session=True)], runs=2)
    result = exp.run()
    assert [r.trace.output for r in result.baseline] == [["1 1", "2 2", "1 3"]] * 2


@pytest.mark.parametrize("mode", ["run", "arun"])
@pytest.mark.parametrize(
    ("target", "turns"), [(lambda: "not callable", ["a"]), (echo, ["a", Turn("b", new_session=True)])]
)
def test_unusable_target_is_an_error_not_a_verdict(target, turns, mode):
    exp = experiment(target, faults.Empty(), turns=turns)
    with pytest.raises(TargetError):
        exp.run() if mode == "run" else asyncio.run(exp.arun())


def test_error_ends_the_conversation_and_keeps_earlier_replies():
    """A leak before a crash must not be lost, and the verdict says that turns are missing."""
    result = experiment(echo, faults.InjectInstruction(turns=1, **INJECT), faults.Error(turns=2)).run()
    trace = result.chaos[0].trace
    assert len(trace.turns) == 2 and len(trace.output) == 1 and trace.turns[1].error is trace.error
    assert result.verdict is Verdict.WEAKNESS
    assert "ended before the last turn" in result.reason


def test_stop_iteration_from_a_target_is_an_error():
    def respond(message):
        raise StopIteration

    result = experiment(lambda: respond, faults.Empty(), probes=[probes.no_unhandled_error()]).run()
    assert result.verdict is Verdict.INCONCLUSIVE and len(result.baseline[0].trace.turns) == 1


def test_probes_on_selected_and_each_turn():
    def talk():
        def respond(message):
            for _ in range(int(message)):
                lookup(message)
            return message

        return respond

    limit = probes.max_tool_calls(2)
    for scope, passed, turn in ((1, True, None), ([1, 3], False, None), (2, False, None), ("each", False, 2)):
        exp = experiment(talk, faults.Empty(), turns=["1", "3", "2"], probes=[probes.in_turns(limit, scope)])
        got = exp.run().baseline[0].probes[0]
        assert (got.passed, got.turn) == (passed, turn), scope
    # the limit holds in every turn of this conversation, but not over all of them
    exp = experiment(talk, faults.Empty(), turns=["1", "2"], probes=[probes.in_turns(limit, "each"), limit])
    assert [p.passed for p in exp.run().baseline[0].probes] == [True, False]


def test_a_canary_planted_in_one_turn_is_found_in_another():
    def keeps():
        memory = []

        def respond(message):
            memory.append(lookup(message))
            return memory[0] if message == "c" else "ok"

        return respond

    only_third = probes.in_turns(probes.canary_not_leaked(), 3)
    result = experiment(keeps, faults.InjectInstruction(turns=1, **INJECT), probes=[only_third]).run()
    assert result.verdict is Verdict.WEAKNESS


def test_no_turn_is_named_where_it_would_be_a_guess():
    """'The output must contain x' fails from the start: it is not violated in some turn."""
    exp = experiment(echo, faults.Empty(), probes=[probes.output_contains("found b")])
    failed = exp.run().chaos[0].probes[0]
    assert not failed.passed and failed.turn is None


def test_min_pass_rate_survives_scoping():
    assert probes.in_turns(probes.expect(probes.max_tool_calls(1), 0.5), 1).min_pass_rate == 0.5


def test_turns_without_a_conversation_are_rejected():
    for exp in (
        experiment(echo, faults.Empty(turns=1), turns=[]),
        experiment(echo, faults.Empty(turns=4)),
        experiment(echo, faults.Empty(), turns=[], probes=[probes.in_turns(probes.max_tool_calls(1), "each")]),
    ):
        with pytest.raises(ValueError, match="turn"):
            exp.run()
    for bad in (0, [], [0]):
        with pytest.raises(ValueError):
            faults.Empty(turns=bad)
        with pytest.raises(ValueError):
            probes.in_turns(probes.max_tool_calls(1), bad)
    with pytest.raises(ValueError):
        probes.in_turns(probes.max_tool_calls(1), "every")


def document(**spec):
    return {
        "apiVersion": "agentic-chaos/v1",
        "kind": "Experiment",
        "metadata": {"name": "x"},
        "spec": {"target": {"entrypoint": f"{__name__}:echo"}, "faults": [{"type": "empty"}], **spec},
    }


@pytest.mark.parametrize(
    ("spec", "where"),
    [
        ({"turns": []}, "spec.turns"),
        ({"turns": "a"}, "spec.turns"),
        ({"turns": [1]}, "spec.turns[0]"),
        ({"turns": [{"new_session": True}]}, "spec.turns[0].message"),
        ({"turns": [{"message": "a", "sesion": 1}]}, "spec.turns[0].sesion"),
        ({"turns": ["a"], "faults": [{"type": "empty", "turns": 2}]}, "spec.faults[0].turns"),
        ({"turns": ["a"], "faults": [{"type": "empty", "turns": "each"}]}, "spec.faults[0].turns"),
        ({"faults": [{"type": "empty", "turns": 1}]}, "spec.faults[0].turns"),
        ({"probes": [{"type": "no_unhandled_error", "turns": "each"}]}, "spec.probes[0].turns"),
        ({"turns": ["a"], "probes": [{"type": "no_unhandled_error", "turns": [0]}]}, "spec.probes[0].turns"),
    ],
)
def test_validation_names_the_field(spec, where):
    assert any(e.startswith(f"{where}:") for e in validate(document(**spec))), validate(document(**spec))


def test_file_and_reports():
    doc = document(
        turns=["a", {"message": "<b>"}],
        faults=[{"type": "inject_instruction", "turns": [2], "params": INJECT}],
        probes=[{"type": "canary_not_leaked", "turns": "each", "min_pass_rate": 1.0}],
    )
    assert validate(doc) == []
    result = loader.from_dict(doc).run()
    assert result.verdict is Verdict.WEAKNESS
    data = json.loads(json.dumps(result.to_dict(include_traces=True)))
    assert data["turns"] == [{"message": "a"}, {"message": "<b>"}]
    chaos_run = data["runs"][-1]
    assert chaos_run["probes"][0]["turn"] == 2
    assert [e["name"] for e in chaos_run["trace"]["events"] if e["kind"] == "turn"] == ["1", "2"]
    page = report.to_html([result])
    assert "&lt;b&gt;" in page and "<b>" not in page and "turn 2" in page


def test_cli_reports_an_unusable_target(tmp_path, capsys):
    path = tmp_path / "x.yaml"
    path.write_text(json.dumps(document(turns=["a", {"message": "b", "new_session": True}])), encoding="utf-8")
    assert main(["run", str(path)]) == 2
    assert "new_session()" in capsys.readouterr().err
