"""Reproducible benchmark modes and manifest safety tests."""

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from corruptix.ai.provider import AIProviderError
from corruptix.cli.main import app
from corruptix.research.benchmark import BenchmarkError, run_benchmark

ROOT = Path(__file__).parents[2]
MANIFEST = ROOT / "benchmarks/datasets/manifest.json"
DETERMINISTIC = ROOT / "benchmarks/experiments/deterministic-development.json"


def _config(tmp_path: Path, mode: str, split: str = "development") -> Path:
    path = tmp_path / "config.json"
    path.write_text(
        json.dumps(
            {"schema_version": "0.4", "mode": mode, "split": split, "repeats": 2}
        ),
        encoding="utf-8",
    )
    return path


class FakeAI:
    """Classify from evidence text without using deterministic classification."""

    def __init__(self) -> None:
        self.prompts: list[dict[str, Any]] = []

    def generate(self, *, model: str, prompt: str, schema: dict[str, Any]) -> str:
        facts: dict[str, Any] = json.loads(prompt.split("\n", 1)[1])
        self.prompts.append(facts)
        header = facts["evidence"][0]["text"]
        category = header.split("AddressSanitizer: ", 1)[1].split()[0]
        if category == "experimental-error":
            category = "UNKNOWN"
        return json.dumps(
            {
                "classification": category,
                "summary": "A diagnostic category was reported.",
                "claims": [
                    {
                        "kind": "diagnostic_category",
                        "value": header.split("AddressSanitizer: ", 1)[1].split()[0],
                        "evidence_ids": [facts["evidence"][0]["id"]],
                    }
                ],
                "missing_information": [],
            }
        )


def test_deterministic_benchmark_and_cli() -> None:
    result = run_benchmark(MANIFEST, DETERMINISTIC)
    assert len(result.runs) == 8
    assert result.config.mode == "deterministic"
    assert result.prompt_version is None
    assert result.accuracy == 1.0  # These four labeled educational fixtures.
    assert result.dedup_pair_accuracy == 1.0
    assert result.repeated_run_consistency == 1.0
    assert result.unsupported_claim_rate is None
    assert result.ai_fallback_rate is None
    assert result.accepted_only_accuracy is None
    cli = CliRunner().invoke(
        app, ["benchmark", str(MANIFEST), "--config", str(DETERMINISTIC), "--json"]
    )
    assert cli.exit_code == 0
    assert json.loads(cli.stdout)["dataset_id"] == "synthetic-asan-0.4"


def test_ai_only_prompt_excludes_deterministic_class(tmp_path: Path) -> None:
    provider = FakeAI()
    result = run_benchmark(MANIFEST, _config(tmp_path, "ai-only"), provider=provider)
    assert result.config.mode == "ai-only"
    assert result.prompt_version == "0.5.1"
    assert all("classification" not in prompt for prompt in provider.prompts)
    assert all(run.ai_status == "accepted" for run in result.runs)
    assert result.evidence_reference_validity == 1.0
    assert result.ai_fallback_rate == 0.0
    assert result.accepted_only_accuracy == 1.0


def test_hybrid_keeps_deterministic_classification(tmp_path: Path) -> None:
    class ContradictingAI(FakeAI):
        def generate(self, *, model: str, prompt: str, schema: dict[str, Any]) -> str:
            return json.dumps(
                {
                    "classification": "UNKNOWN",
                    "summary": "Unclear.",
                    "claims": [],
                    "missing_information": [],
                }
            )

    result = run_benchmark(
        MANIFEST, _config(tmp_path, "hybrid", "heldout"), provider=ContradictingAI()
    )
    assert all(run.case_id.startswith("held-") for run in result.runs)
    assert result.runs[0].predicted == "heap-buffer-overflow"
    assert result.runs[0].ai_status == "fallback"
    assert result.runs[0].ai_issues


def test_all_fallbacks_do_not_claim_model_accuracy(tmp_path: Path) -> None:
    class UnavailableAI:
        def generate(self, *, model: str, prompt: str, schema: dict[str, Any]) -> str:
            raise AIProviderError("Cannot connect to local Ollama")

    result = run_benchmark(
        MANIFEST, _config(tmp_path, "ai-only"), provider=UnavailableAI()
    )
    assert result.ai_fallback_rate == 1.0
    assert result.accepted_only_accuracy is None
    assert result.failure_reason_counts == {"Cannot connect to local Ollama": 8}
    assert all(run.ai_issues for run in result.runs)


def test_fixture_hash_mismatch_stops_experiment(tmp_path: Path) -> None:
    report = tmp_path / "report.log"
    report.write_bytes((ROOT / "examples/diagnostic_reports/sample.log").read_bytes())
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": "0.4",
                "dataset_id": "tampered",
                "cases": [
                    {
                        "id": "one",
                        "path": "report.log",
                        "sha256": "0" * 64,
                        "label": "heap-use-after-free",
                        "split": "development",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(BenchmarkError, match="hash differs"):
        run_benchmark(manifest, _config(tmp_path, "deterministic"))


def test_manifest_path_cannot_escape_dataset(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": "0.4",
                "dataset_id": "escape",
                "cases": [
                    {
                        "id": "one",
                        "path": "../outside.log",
                        "sha256": "0" * 64,
                        "label": "UNKNOWN",
                        "split": "development",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(BenchmarkError, match="inside"):
        run_benchmark(manifest, _config(tmp_path, "deterministic"))
