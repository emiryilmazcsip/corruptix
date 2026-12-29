"""Terminal navigation through the same commands used by the CLI."""

import json
from pathlib import Path

import pytest
from pytest import MonkeyPatch
from typer.testing import CliRunner

from corruptix.cli.main import app

runner = CliRunner()
SAMPLE = Path(__file__).parents[2] / "examples/diagnostic_reports/sample.log"


def test_noninteractive_start_shows_help_without_prompting() -> None:
    result = runner.invoke(app, [])
    assert result.exit_code == 0
    assert "Usage:" in result.stdout
    assert "Select [" not in result.stdout
    result = runner.invoke(app, ["menu"])
    assert result.exit_code == 2
    assert "interactive terminal" in result.output


@pytest.mark.parametrize("args", [[], ["menu"]])
def test_menu_dispatches_doctor_and_returns(
    monkeypatch: MonkeyPatch, args: list[str]
) -> None:
    monkeypatch.setattr("corruptix.cli.main.interactive_terminal", lambda: True)
    result = runner.invoke(app, args, input="bad\n5\n\n0\n")
    assert result.exit_code == 0
    assert "CORRUPTIX" in result.stdout
    assert "Corruptix doctor" in result.stdout
    assert "Corruptix closed." in result.stdout


def test_menu_analyzes_quoted_path_with_spaces(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    path = tmp_path / "report with spaces.log"
    path.write_bytes(SAMPLE.read_bytes())
    monkeypatch.setattr("corruptix.cli.main.interactive_terminal", lambda: True)
    result = runner.invoke(app, ["menu"], input=f'1\n"{path}"\nn\n\n0\n')
    assert result.exit_code == 0
    assert "heap-use-after-free" in result.stdout


def test_menu_recovers_after_analysis_error(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr("corruptix.cli.main.interactive_terminal", lambda: True)
    result = runner.invoke(app, ["menu"], input="1\nabsent-file.log\nn\n\n5\n\n0\n")
    assert result.exit_code == 0
    assert "File does not exist" in result.output
    assert "Corruptix doctor" in result.stdout


def test_fuzz_menu_requires_confirmation(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr("corruptix.cli.main.interactive_terminal", lambda: True)

    def unexpected_run(*args: object, **kwargs: object) -> None:
        pytest.fail("Declined fuzzing must never execute a target")

    monkeypatch.setattr("corruptix.cli.main.run_libfuzzer", unexpected_run)
    result = runner.invoke(app, ["menu"], input="3\ntarget\ncorpus\nrun\n1\nn\n0\n")
    assert result.exit_code == 0
    assert "Run this executable" in result.stdout


def test_blank_path_and_eof_exit_cleanly(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr("corruptix.cli.main.interactive_terminal", lambda: True)
    result = runner.invoke(app, ["menu"], input="1\n\n")
    assert result.exit_code == 0
    assert "Corruptix closed." in result.stdout


def test_json_command_has_no_banner(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr("corruptix.cli.main.interactive_terminal", lambda: True)
    result = runner.invoke(app, ["doctor", "--json"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["status"] == "ready"


def test_menu_inspects_crash_evidence_and_returns(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr("corruptix.cli.main.interactive_terminal", lambda: True)
    result = runner.invoke(app, ["menu"], input=f"10\n{SAMPLE}\nn\n\n0\n")
    assert result.exit_code == 0
    assert "Faulting access" in result.stdout
    assert "Report line 2" in result.stdout
    assert "example.c:12" in result.stdout
    assert "Corruptix closed." in result.stdout


def test_menu_can_expand_full_stacks(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr("corruptix.cli.main.interactive_terminal", lambda: True)
    fixture = Path(__file__).parents[1] / "fixtures/asan_uaf_roles.log"
    result = runner.invoke(app, ["menu"], input=f"10\n{fixture}\ny\n\n0\n")
    assert result.exit_code == 0
    assert "pthread_create" in result.stdout
    assert "Reported line:" in result.stdout
