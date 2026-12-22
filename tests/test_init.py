import subprocess
import sys

import jsonschema
import pytest
import yaml

from agentic_chaos_security import schema
from agentic_chaos_security.cli import main


def cli(cwd, *args):
    command = [sys.executable, "-m", "agentic_chaos_security.cli", *args]
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=60)


def test_init_gives_a_working_project(tmp_path):
    created = cli(tmp_path, "init")
    assert created.returncode == 0, created.stderr
    files = sorted((tmp_path / "chaos_experiments/experiments").glob("*.yaml"))
    assert len(files) == 3
    for path in files:
        jsonschema.validate(yaml.safe_load(path.read_text(encoding="utf-8")), schema.json_schema())

    first = cli(tmp_path, "run", "chaos_experiments/experiments")
    assert first.returncode == 1 and "tool-timeout: WEAKNESS-FOUND" in first.stdout
    assert "3 experiment(s): 1 weakness(es), 0 inconclusive" in first.stdout

    # the fix the starter agent asks for makes every experiment hold
    agent = tmp_path / "chaos_experiments/agent.py"
    source = agent.read_text(encoding="utf-8")
    call = '    order = lookup_order("A-17")\n'
    assert call in source
    fixed = f'    try:\n    {call}    except TimeoutError:\n        return "Please try again later."\n'
    agent.write_text(source.replace(call, fixed), encoding="utf-8")
    assert cli(tmp_path, "run", "chaos_experiments/experiments", "--jobs", "3").returncode == 0


def test_init_never_overwrites_without_force(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["init", "tests/chaos_lab"]) == 0
    agent = tmp_path / "tests/chaos_lab/agent.py"
    agent.write_text("mine", encoding="utf-8")
    assert main(["init", "tests/chaos_lab"]) == 2 and agent.read_text(encoding="utf-8") == "mine"
    assert "already there" in capsys.readouterr().err
    assert main(["init", "tests/chaos_lab", "--force"]) == 0 and agent.read_text(encoding="utf-8") != "mine"
    experiment = (tmp_path / "tests/chaos_lab/experiments/tool-timeout.yaml").read_text(encoding="utf-8")
    assert "tests.chaos_lab.agent:run" in experiment


@pytest.mark.parametrize("directory", ["../outside", "with-dash", "/abs", "."])
def test_init_rejects_paths_python_cannot_import(tmp_path, monkeypatch, directory):
    monkeypatch.chdir(tmp_path)
    assert main(["init", directory]) == 2 and not list(tmp_path.iterdir())
