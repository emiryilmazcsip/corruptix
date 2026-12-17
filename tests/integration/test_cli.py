"""CLI behavior through Typer's command runner."""

import json
from pathlib import Path

from pytest import MonkeyPatch
from typer.testing import CliRunner

from corruptix.cli.main import app

runner = CliRunner()
SAMPLE = Path(__file__).parents[2] / "examples/diagnostic_reports/sample.log"


def test_help_and_version() -> None:
    assert runner.invoke(app, ["--help"]).exit_code == 0
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "0.1.1" in result.stdout


def test_doctor_without_ollama(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr("corruptix.cli.main.shutil.which", lambda _: None)
    result = runner.invoke(app, ["doctor", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["status"] == "ready"
    assert data["ollama_available"] is False


def test_analyze_json() -> None:
    result = runner.invoke(app, ["analyze", str(SAMPLE), "--json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["format"] == "addresssanitizer"
    assert len(data["sha256"]) == 64


def test_errors_are_machine_readable(tmp_path: Path) -> None:
    result = runner.invoke(app, ["analyze", str(tmp_path / "absent.log"), "--json"])
    assert result.exit_code == 2
    assert json.loads(result.stdout)["exit_code"] == 2


def test_rejected_artifacts_have_predictable_exit_codes(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    cases = [
        ("empty.log", b"", 2),
        ("invalid.log", b"\xff", 2),
        ("unsupported.log", b"Synthetic unsupported report\n", 3),
        ("malformed.log", b"==1==ERROR: AddressSanitizer:\n", 4),
    ]
    for name, contents, expected_code in cases:
        path = tmp_path / name
        path.write_bytes(contents)
        result = runner.invoke(app, ["analyze", str(path), "--json"])
        assert result.exit_code == expected_code
        assert json.loads(result.stdout)["exit_code"] == expected_code

    symlink = tmp_path / "link.log"
    try:
        symlink.symlink_to(tmp_path / "unsupported.log")
    except PermissionError:
        pass  # Windows hosts may forbid unprivileged symbolic link creation.
    else:
        result = runner.invoke(app, ["analyze", str(symlink), "--json"])
        assert result.exit_code == 2

    monkeypatch.setenv("CORRUPTIX_MAX_ARTIFACT_BYTES", "10")
    result = runner.invoke(
        app, ["analyze", str(tmp_path / "unsupported.log"), "--json"]
    )
    assert result.exit_code == 2
    assert "exceeds" in json.loads(result.stdout)["error"]
