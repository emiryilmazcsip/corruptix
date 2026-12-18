"""Run labeled local experiments without inventing performance results."""

import hashlib
import json
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import psutil
from pydantic import BaseModel, ConfigDict, Field, model_validator

from corruptix.ai.interpret import PROMPT_VERSION, interpret
from corruptix.ai.provider import AIProvider, OllamaProvider
from corruptix.core.analysis import analyze_report
from corruptix.core.config import AppConfig
from corruptix.core.exceptions import CorruptixError
from corruptix.ingestion.text import read_diagnostic_text
from corruptix.models.diagnostic import ErrorClass

Mode = Literal["deterministic", "ai-only", "hybrid"]
Split = Literal["development", "heldout"]


class BenchmarkError(CorruptixError):
    """A benchmark manifest or fixture is invalid."""


class DatasetCase(BaseModel):
    """One labeled local diagnostic report."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str = Field(min_length=1, max_length=80)
    path: str = Field(min_length=1)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    label: ErrorClass
    split: Split
    cluster: str | None = None


class DatasetManifest(BaseModel):
    """Immutable dataset selection with split and content hashes."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["0.4"] = "0.4"
    dataset_id: str = Field(min_length=1)
    cases: list[DatasetCase] = Field(min_length=1)

    @model_validator(mode="after")
    def unique_cases(self) -> "DatasetManifest":
        """Disallow ambiguous case identifiers and shared split paths."""
        if len({case.id for case in self.cases}) != len(self.cases):
            raise ValueError("duplicate case IDs")
        if len({case.path for case in self.cases}) != len(self.cases):
            raise ValueError("dataset paths must be unique")
        return self


class ExperimentConfig(BaseModel):
    """Reproducible mode, split, model, and repetition settings."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["0.4"] = "0.4"
    mode: Mode
    split: Split
    repeats: int = Field(default=1, ge=1, le=10)
    model: str = Field(default="qwen2.5-coder:7b", min_length=1, max_length=100)


class CaseRun(BaseModel):
    """One measured prediction for one dataset case and repetition."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    case_id: str
    repeat: int
    expected: ErrorClass
    predicted: ErrorClass
    fingerprint: str
    ai_status: Literal["accepted", "fallback"] | None = None
    ai_issues: list[str] = Field(default_factory=list)
    latency_ms: float = Field(ge=0)


class BenchmarkResult(BaseModel):
    """Measured experiment data; unavailable measures remain null."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["0.4.1"] = "0.4.1"
    dataset_id: str
    manifest_sha256: str
    config: ExperimentConfig
    prompt_version: str | None
    timestamp_utc: datetime
    runs: list[CaseRun]
    accuracy: float
    accepted_only_accuracy: float | None
    ai_fallback_rate: float | None
    failure_reason_counts: dict[str, int]
    macro_precision: float
    macro_recall: float
    macro_f1: float
    abstention_rate: float
    evidence_reference_validity: float | None
    unsupported_claim_rate: float | None = None
    mean_latency_ms: float
    cpu_seconds: float
    max_observed_rss_bytes: int
    dedup_pair_accuracy: float | None
    repeated_run_consistency: float | None


def _load_json(path: Path) -> tuple[bytes, object]:
    try:
        raw, text = read_diagnostic_text(path, max_bytes=1024 * 1024)
        return raw, json.loads(text)
    except (CorruptixError, ValueError) as exc:
        raise BenchmarkError(f"Cannot read benchmark JSON: {path}") from exc


def _fixture_path(root: Path, relative: str) -> Path:
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts:
        raise BenchmarkError("Dataset path must stay inside the manifest directory")
    target = (root / path).resolve()
    if not target.is_relative_to(root.resolve()):
        raise BenchmarkError("Dataset path escapes the manifest directory")
    return root / path


def _scores(runs: list[CaseRun]) -> tuple[float, float, float, float]:
    labels = {item.expected for item in runs} | {item.predicted for item in runs}
    precision: list[float] = []
    recall: list[float] = []
    f1: list[float] = []
    for label in labels:
        tp = sum(item.expected == label and item.predicted == label for item in runs)
        fp = sum(item.expected != label and item.predicted == label for item in runs)
        fn = sum(item.expected == label and item.predicted != label for item in runs)
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / (tp + fn) if tp + fn else 0.0
        precision.append(p)
        recall.append(r)
        f1.append(2 * p * r / (p + r) if p + r else 0.0)
    count = len(labels)
    return (
        sum(item.expected == item.predicted for item in runs) / len(runs),
        sum(precision) / count,
        sum(recall) / count,
        sum(f1) / count,
    )


def _dedup_score(cases: list[DatasetCase], runs: list[CaseRun]) -> float | None:
    labeled = [case for case in cases if case.cluster is not None]
    if len(labeled) < 2:
        return None
    fingerprints = {run.case_id: run.fingerprint for run in runs if run.repeat == 1}
    agreements: list[bool] = []
    for index, left in enumerate(labeled):
        for right in labeled[index + 1 :]:
            expected = left.cluster == right.cluster
            actual = fingerprints[left.id] == fingerprints[right.id]
            agreements.append(expected == actual)
    return sum(agreements) / len(agreements)


def run_benchmark(
    manifest_path: Path,
    config_path: Path,
    *,
    provider: AIProvider | None = None,
) -> BenchmarkResult:
    """Evaluate one split and mode with immutable fixture hashes."""
    from pydantic import ValidationError

    raw, manifest_data = _load_json(manifest_path)
    _, config_data = _load_json(config_path)
    try:
        manifest = DatasetManifest.model_validate(manifest_data)
        config = ExperimentConfig.model_validate(config_data)
    except ValidationError as exc:
        raise BenchmarkError("Invalid dataset manifest or experiment config") from exc
    cases = [case for case in manifest.cases if case.split == config.split]
    if not cases:
        raise BenchmarkError(f"No {config.split} cases in dataset")
    if config.mode != "deterministic" and provider is None:
        provider = OllamaProvider()
    process = psutil.Process()
    cpu_start = time.process_time()
    rss_max = process.memory_info().rss
    runs: list[CaseRun] = []
    references = 0
    valid_references = 0
    for repeat in range(1, config.repeats + 1):
        for case in cases:
            target = _fixture_path(manifest_path.parent, case.path)
            started = time.perf_counter()
            result = analyze_report(target, AppConfig.from_env())
            if result.artifact.sha256 != case.sha256:
                raise BenchmarkError(f"Fixture hash differs from manifest: {case.id}")
            prediction: ErrorClass = result.finding.classification
            ai_status = None
            ai_issues: list[str] = []
            if config.mode != "deterministic":
                assert provider is not None
                checked = interpret(
                    result,
                    provider,
                    model=config.model,
                    enforce_classification=config.mode == "hybrid",
                )
                ai_status = checked.status
                ai_issues = checked.issues
                if config.mode == "ai-only":
                    prediction = (
                        checked.response.classification
                        if checked.response
                        else "UNKNOWN"
                    )
                if checked.response:
                    known = {item.id for item in result.report.evidence}
                    for claim in checked.response.claims:
                        references += len(claim.evidence_ids)
                        valid_references += sum(
                            item in known for item in claim.evidence_ids
                        )
            runs.append(
                CaseRun(
                    case_id=case.id,
                    repeat=repeat,
                    expected=case.label,
                    predicted=prediction,
                    fingerprint=result.fingerprint,
                    ai_status=ai_status,
                    ai_issues=ai_issues,
                    latency_ms=(time.perf_counter() - started) * 1000,
                )
            )
            rss_max = max(rss_max, process.memory_info().rss)
    accuracy, precision, recall, f1 = _scores(runs)
    accepted = [run for run in runs if run.ai_status == "accepted"]
    reasons = Counter(issue for run in runs for issue in run.ai_issues)
    by_case: dict[str, list[ErrorClass]] = defaultdict(list)
    for run in runs:
        by_case[run.case_id].append(run.predicted)
    consistency = (
        sum(
            Counter(values).most_common(1)[0][1] / len(values)
            for values in by_case.values()
        )
        / len(by_case)
        if config.repeats > 1
        else None
    )
    return BenchmarkResult(
        dataset_id=manifest.dataset_id,
        manifest_sha256=hashlib.sha256(raw).hexdigest(),
        config=config,
        prompt_version=PROMPT_VERSION if config.mode != "deterministic" else None,
        timestamp_utc=datetime.now(UTC),
        runs=runs,
        accuracy=accuracy,
        accepted_only_accuracy=(
            sum(run.expected == run.predicted for run in accepted) / len(accepted)
            if accepted
            else None
        ),
        ai_fallback_rate=(
            sum(run.ai_status == "fallback" for run in runs) / len(runs)
            if config.mode != "deterministic"
            else None
        ),
        failure_reason_counts=dict(reasons),
        macro_precision=precision,
        macro_recall=recall,
        macro_f1=f1,
        abstention_rate=sum(run.predicted == "UNKNOWN" for run in runs) / len(runs),
        evidence_reference_validity=(
            valid_references / references if references else None
        ),
        mean_latency_ms=sum(run.latency_ms for run in runs) / len(runs),
        cpu_seconds=time.process_time() - cpu_start,
        max_observed_rss_bytes=rss_max,
        dedup_pair_accuracy=_dedup_score(cases, runs),
        repeated_run_consistency=consistency,
    )
