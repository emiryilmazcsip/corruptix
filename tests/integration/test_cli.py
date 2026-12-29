"""CLI behavior through Typer's command runner."""

import json
import sys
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
    assert "0.8.2" in result.stdout


def test_doctor_without_ollama(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr("corruptix.cli.main.shutil.which", lambda _: None)
    result = runner.invoke(app, ["doctor", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["status"] == "ready"
    assert data["ollama_available"] is False
    assert data["clang_available"] is False
    assert data["llvm_cov_available"] is False


def test_analyze_json() -> None:
    result = runner.invoke(app, ["analyze", str(SAMPLE), "--json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["format"] == "addresssanitizer"
    assert len(data["sha256"]) == 64


def test_analysis_details_show_access_and_provenance() -> None:
    result = runner.invoke(app, ["analyze", str(SAMPLE), "--details"])
    assert result.exit_code == 0
    assert "Faulting access" in result.stdout
    assert "4 bytes" in result.stdout
    assert "Report line 2" in result.stdout
    assert "example.c:12" in result.stdout
    assert "Free stack" in result.stdout


def test_details_reject_conflicting_formats() -> None:
    for option in ("--json", "--markdown", "--review-json"):
        result = runner.invoke(app, ["analyze", str(SAMPLE), "--details", option])
        assert result.exit_code == 2
        assert json.loads(result.stdout)["error"] == "Choose one output format"


def test_details_are_available_after_ai_fallback(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setenv("CORRUPTIX_OLLAMA_URL", "https://example.com:11434")
    result = runner.invoke(app, ["analyze", str(SAMPLE), "--details", "--ai"])
    assert result.exit_code == 0
    assert "fallback" in result.stdout
    assert "Faulting access" in result.stdout
    assert "example.c:12" in result.stdout


def test_full_stack_requires_details_and_expands_frames() -> None:
    result = runner.invoke(app, ["analyze", str(SAMPLE), "--full-stack"])
    assert result.exit_code == 2
    assert json.loads(result.stdout)["error"] == "--full-stack requires --details"
    fixture = Path(__file__).parents[1] / "fixtures/asan_uaf_roles.log"
    result = runner.invoke(app, ["analyze", str(fixture), "--details", "--full-stack"])
    assert result.exit_code == 0
    assert "pthread_create" in result.stdout
    assert "Reported line:" in result.stdout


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


def test_ai_bad_endpoint_keeps_deterministic_result(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setenv("CORRUPTIX_OLLAMA_URL", "https://example.com:11434")
    result = runner.invoke(app, ["analyze", str(SAMPLE), "--ai", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["finding"]["classification"] == "heap-use-after-free"
    assert data["ai"]["status"] == "fallback"


def test_ai_cli_accepts_checked_local_response(monkeypatch: MonkeyPatch) -> None:
    class StubProvider:
        def generate(self, *, model: str, prompt: str, schema: object) -> str:
            facts = json.loads(prompt.split("\n", 1)[1])
            return json.dumps(
                {
                    "classification": facts["classification"],
                    "summary": "The report includes a read.",
                    "summary_hypothesis": False,
                    "claims": [
                        {
                            "kind": "access_kind",
                            "value": "READ",
                            "evidence_ids": [facts["evidence"][1]["id"]],
                        }
                    ],
                    "missing_information": [],
                }
            )

    monkeypatch.setattr("corruptix.cli.main.OllamaProvider", lambda _: StubProvider())
    response = runner.invoke(app, ["analyze", str(SAMPLE), "--ai", "--json"])
    assert response.exit_code == 0
    data = json.loads(response.stdout)
    assert data["ai"]["status"] == "accepted"
    assert data["ai"]["response"]["summary_hypothesis"] is True

    review = runner.invoke(app, ["analyze", str(SAMPLE), "--ai", "--review-json"])
    assert review.exit_code == 0
    packet = json.loads(review.stdout)
    assert packet["schema_version"] == "0.6"
    assert packet["ai_status"] == "accepted"
    assert packet["claims"][0]["kind"] == "access_kind"
    assert packet["claims"][0]["source_line"] == 2
    assert packet["claims"][0]["observation"] == "Memory access"
    assert packet["claims"][0]["excerpt"].startswith("READ of size 4")
    assert packet["summary_hypothesis"] is True
    assert "source_path" not in packet


def test_review_json_requires_ai() -> None:
    result = runner.invoke(app, ["analyze", str(SAMPLE), "--review-json"])
    assert result.exit_code == 2
    assert json.loads(result.stdout)["error"] == "--review-json requires --ai"


def test_review_json_preserves_fallback(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setenv("CORRUPTIX_OLLAMA_URL", "https://example.com:11434")
    result = runner.invoke(app, ["analyze", str(SAMPLE), "--ai", "--review-json"])
    assert result.exit_code == 0
    packet = json.loads(result.stdout)
    assert packet["deterministic_classification"] == "heap-use-after-free"
    assert packet["ai_status"] == "fallback"
    assert packet["claims"] == []
    assert packet["ai_issues"] == ["Invalid local Ollama URL"]


def test_coverage_cli_reads_llvm_export(tmp_path: Path) -> None:
    path = tmp_path / "coverage.json"
    path.write_text(
        json.dumps(
            {
                "type": "llvm.coverage.json.export",
                "version": "2.0.1",
                "data": [
                    {
                        "files": [
                            {
                                "filename": "/home/user/src/parser.cpp",
                                "summary": {"lines": {"count": 10, "covered": 7}},
                            }
                        ],
                        "totals": {"lines": {"count": 10, "covered": 7}},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    response = runner.invoke(app, ["coverage", str(path), "--json"])
    assert response.exit_code == 0
    data = json.loads(response.stdout)
    assert data["line_percent"] == 70.0
    assert data["files"][0]["name"] == "parser.cpp"
    assert "/home/user" not in response.stdout


def test_fuzz_cli_rejects_missing_target(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "seed").write_bytes(b"seed")
    response = runner.invoke(
        app,
        [
            "fuzz",
            str(tmp_path / "missing"),
            str(corpus),
            "--output",
            str(tmp_path / "run"),
            "--json",
        ],
    )
    assert response.exit_code == 2
    assert json.loads(response.stdout)["exit_code"] == 2
    assert not (tmp_path / "run").exists()


def test_fuzz_cli_runs_explicit_local_target(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "seed").write_bytes(b"seed")
    output = tmp_path / "run"
    response = runner.invoke(
        app,
        [
            "fuzz",
            str(Path(sys.executable).resolve()),
            str(corpus),
            "--output",
            str(output),
            "--seconds",
            "1",
            "--target-arg=-c",
            "--target-arg=print('done')",
            "--json",
        ],
    )
    assert response.exit_code == 0
    data = json.loads(response.stdout)
    assert data["status"] == "completed"
    assert data["seed_count"] == 1
    assert (output / "fuzz.log").read_text() == "done\n"
