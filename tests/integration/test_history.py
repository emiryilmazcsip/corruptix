"""Local history and duplicate grouping tests."""

import json
from pathlib import Path

from pytest import MonkeyPatch
from typer.testing import CliRunner

from corruptix.cli.main import app

SAMPLE = Path(__file__).parents[2] / "examples/diagnostic_reports/sample.log"
runner = CliRunner()


def test_save_history_and_dedup(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setenv("CORRUPTIX_DATA_DIR", str(tmp_path / "data"))
    for _ in range(2):
        result = runner.invoke(app, ["analyze", str(SAMPLE), "--save", "--json"])
        assert result.exit_code == 0
        assert json.loads(result.stdout)["finding"]["classification"] == (
            "heap-use-after-free"
        )
    history = runner.invoke(app, ["history", "--json"])
    assert history.exit_code == 0
    assert len(json.loads(history.stdout)) == 2
    clusters = runner.invoke(app, ["dedup", "--json"])
    assert clusters.exit_code == 0
    assert json.loads(clusters.stdout)[0]["count"] == 2
    database = (tmp_path / "data" / "history.sqlite3").read_bytes()
    assert b"READ of size 4" not in database


def test_markdown_cli(tmp_path: Path) -> None:
    result = runner.invoke(app, ["analyze", str(SAMPLE), "--markdown"])
    assert result.exit_code == 0
    assert "# Corruptix analysis" in result.stdout
    assert "## Evidence" in result.stdout
    assert not (tmp_path / "history.sqlite3").exists()
