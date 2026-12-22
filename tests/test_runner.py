"""How runs are executed: threads, running event loops, parallel runs, budgets."""

import asyncio
import concurrent.futures as cf
import logging
import threading
import time

import pytest

import agentic_chaos_security as chaos
from agentic_chaos_security import Experiment, Verdict, faults, loader, probes
from agentic_chaos_security.runtime import Budget, Session, bound


@chaos.tool
def work(value: int = 1) -> int:
    return value


def experiment(target, fault=None, **options) -> Experiment:
    options.setdefault("probes", [probes.no_unhandled_error()])
    return Experiment(name="runner", target=target, faults=[fault or faults.Timeout("work")], **options)


# --- threads ----------------------------------------------------------------------------------


def in_executor():
    with cf.ThreadPoolExecutor(2) as executor:
        return list(executor.map(work, range(3)))


def in_thread():
    errors = []

    def call():
        try:
            work()
        except TimeoutError as exc:
            errors.append(exc)

    thread = threading.Thread(target=call)
    thread.start()
    thread.join()
    if errors:
        raise errors[0]


async def in_loop_executor():
    return await asyncio.get_running_loop().run_in_executor(None, work)


@pytest.mark.parametrize("target", [in_executor, in_thread, in_loop_executor])
def test_faults_reach_worker_threads(target):
    assert experiment(target).run().verdict is Verdict.WEAKNESS


def test_other_threads_stay_unaffected():
    """Traffic that does not come from the run must never be faulted, even in a pool the run also uses."""
    with cf.ThreadPoolExecutor(1) as shared:
        go, done = threading.Event(), []

        def bystander():
            go.wait(5)
            done.append(shared.submit(work).result(5))
            done.append(work())

        thread = threading.Thread(target=bystander)
        thread.start()
        with bound(Session([faults.Timeout("work")])):
            with pytest.raises(TimeoutError):
                shared.submit(work).result(5)  # starts the worker thread from inside the session
            go.set()
            thread.join(5)
        assert done == [1, 1]
        assert shared.submit(work).result(5) == 1


def test_patches_are_removed_and_leftover_threads_are_released():
    submit, start = cf.ThreadPoolExecutor.submit, threading.Thread.start
    release, results = threading.Event(), []

    def leftover():
        release.wait(5)
        results.append(work())

    with bound(Session([faults.Timeout("work")])):
        assert cf.ThreadPoolExecutor.submit is not submit
        thread = threading.Thread(target=leftover)
        thread.start()
    assert cf.ThreadPoolExecutor.submit is submit and threading.Thread.start is start
    release.set()
    thread.join(5)
    assert results == [1]  # the run is over: its threads are no longer faulted


# --- running event loop -------------------------------------------------------------------------


async def async_target():
    await asyncio.sleep(0)
    return work()


def test_run_and_arun_inside_a_running_loop():
    async def main():
        loops = []

        async def target():
            loops.append(asyncio.get_running_loop())
            return work()

        blocking = experiment(async_target).run()
        native = await experiment(target).arun()
        sync = await experiment(work).arun()
        assert all(loop is asyncio.get_running_loop() for loop in loops)
        return blocking, native, sync

    for result in asyncio.run(main()):
        assert result.verdict is Verdict.WEAKNESS and result.baseline[0].passed


# --- parallel runs ------------------------------------------------------------------------------


def test_parallel_runs_are_faster_and_give_the_same_result():
    def target():
        time.sleep(0.05)
        return work()

    fault = faults.Error("work", probability=0.5)
    started = time.monotonic()
    sequential = experiment(target, fault, runs=10).run()
    middle = time.monotonic()
    parallel = experiment(target, fault, runs=10, concurrency=10).run()
    assert time.monotonic() - middle < (middle - started) / 2
    assert [r.passed for r in parallel.chaos] == [r.passed for r in sequential.chaos]
    assert [r.index for r in parallel.chaos] == list(range(10)) and 0 < parallel.chaos_pass_rate < 1
    assert [r.passed for r in asyncio.run(experiment(target, fault, runs=10, concurrency=10).arun()).chaos] == [
        r.passed for r in sequential.chaos
    ]


def test_logs_are_attributed_to_their_own_run():
    barrier = threading.Barrier(4)

    def target():
        value = threading.get_ident()
        barrier.wait(5)
        logging.getLogger("app").warning("run %s", value)
        barrier.wait(5)
        return str(value)

    result = experiment(target, faults.Latency("work"), runs=4, concurrency=4, baseline=False).run()
    for run in result.chaos:
        assert [e.data["message"] for e in run.trace.of("log")] == [f"run {run.trace.output}"]


# --- budget -------------------------------------------------------------------------------------


@chaos.llm
def model() -> dict:
    return {"model": "m-large", "usage": {"input_tokens": 60, "output_tokens": 40}}


def answer() -> str:
    model()
    work()
    return "ok"


def test_budget_stops_before_the_next_run():
    budget = Budget(max_tokens=250)
    result = experiment(answer, faults.Latency("work", seconds=0), runs=10, budget=budget).run()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.reason.startswith("token budget used up: 300 of 250; 17 run(s) missing")
    assert budget.tokens == 300 and len(result.baseline) == 3


def test_budget_stops_a_runaway_loop_that_swallows_exceptions():
    def runaway():
        while True:
            try:
                model()
            except Exception:
                pass

    result = experiment(runaway, runs=1, baseline=False, budget=Budget(max_tokens=500)).run()
    assert result.chaos[0].aborted and result.verdict is Verdict.INCONCLUSIVE


def test_cost_budget_and_shared_budget():
    prices = {"m-*": {"input": 1_000_000, "output": 0}}
    assert experiment(answer, runs=2, budget=Budget(max_cost=100, prices=prices)).run().verdict is Verdict.INCONCLUSIVE
    shared = Budget(max_tokens=150)
    ok = faults.Latency("work", seconds=0)
    assert experiment(answer, ok, shared_budgets=[shared]).run().verdict is Verdict.HELD
    assert experiment(answer, ok, shared_budgets=[shared]).run().verdict is Verdict.INCONCLUSIVE
    with pytest.raises(ValueError):
        Budget(max_cost=1)


def test_found_weakness_survives_an_exhausted_budget():
    result = experiment(answer, runs=5, baseline=False, budget=Budget(max_tokens=200)).run()
    assert result.verdict is Verdict.WEAKNESS


def test_budget_reports_when_usage_is_unknown():
    @chaos.llm
    def silent():
        return "text only"

    def target():
        silent()
        return work()

    result = experiment(target, faults.Latency("work", seconds=0), budget=Budget(max_tokens=1)).run()
    assert result.verdict is Verdict.HELD and "budget not enforced" in result.reason


def test_file_format():
    doc = {
        "apiVersion": "agentic-chaos/v1",
        "kind": "Experiment",
        "metadata": {"name": "f"},
        "spec": {
            "target": {"entrypoint": "examples.mailbot.agent:hardened"},
            "concurrency": 3,
            "budget": {"max_tokens": 5, "max_cost": 1.5, "prices": {"*": {"input": 1, "output": 2}}},
            "faults": [{"type": "error", "pattern": "intermittent", "burst": 2, "gap": 3}],
        },
    }
    loaded = loader.from_dict(doc)
    assert loaded.concurrency == 3 and loaded.budget and loaded.budget.max_cost == 1.5
    assert (loaded.faults[0].pattern, loaded.faults[0].burst, loaded.faults[0].gap) == ("intermittent", 2, 3)
    doc["spec"]["budget"] = {"max_cost": 1, "max_token": 3}
    doc["spec"]["faults"][0]["pattern"] = "often"
    doc["spec"]["concurrency"] = 0
    with pytest.raises(loader.ValidationError) as info:
        loader.from_dict(doc)
    text = str(info.value)
    for expected in ("did you mean 'max_tokens'", "budget.prices: required", "faults[0].pattern", "spec.concurrency"):
        assert expected in text
