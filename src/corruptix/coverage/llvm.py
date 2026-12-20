"""Bounded, read-only analysis of llvm-cov export JSON."""

import hashlib
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, ValidationError

from corruptix.core.exceptions import ArtifactError, UnsupportedFormatError
from corruptix.ingestion.text import read_diagnostic_text

MAX_COVERAGE_BYTES = 20 * 1024 * 1024
MAX_COVERAGE_FILES = 10_000


class _Count(BaseModel):
    count: StrictInt = Field(ge=0)
    covered: StrictInt = Field(ge=0)


class _Summary(BaseModel):
    lines: _Count
    branches: _Count | None = None


class _File(BaseModel):
    filename: str = Field(min_length=1, max_length=4096)
    summary: _Summary


class _Data(BaseModel):
    files: list[_File] = Field(max_length=MAX_COVERAGE_FILES)
    totals: _Summary


class _Export(BaseModel):
    type: Literal["llvm.coverage.json.export"]
    version: str
    data: list[_Data] = Field(min_length=1, max_length=100)


class CoverageFile(BaseModel):
    """One source file's LLVM line coverage without its absolute path."""

    model_config = ConfigDict(frozen=True)
    name: str
    path_sha256: str
    lines_total: int
    lines_covered: int
    line_percent: float | None


class CoverageResult(BaseModel):
    """Source coverage counts from an existing local LLVM export."""

    model_config = ConfigDict(frozen=True)
    schema_version: Literal["0.7"] = "0.7"
    format: Literal["llvm-cov-json"] = "llvm-cov-json"
    llvm_export_version: str
    artifact_sha256: str
    lines_total: int
    lines_covered: int
    line_percent: float | None
    branches_total: int | None
    branches_covered: int | None
    branch_percent: float | None
    files: list[CoverageFile]


def _percentage(covered: int, count: int) -> float | None:
    return round(100 * covered / count, 2) if count else None


def _display_name(path: str) -> str:
    name = PureWindowsPath(path).name if "\\" in path else PurePosixPath(path).name
    return re.sub(r"[\x00-\x1f\x7f]", "?", name)[:200]


def analyze_llvm_coverage(path: Path) -> CoverageResult:
    """Read one bounded LLVM export and calculate source-line coverage."""
    raw, text = read_diagnostic_text(path, max_bytes=MAX_COVERAGE_BYTES)
    try:
        report = _Export.model_validate_json(text)
    except ValidationError as exc:
        if any(
            error["loc"] == ("type",) and error["type"] == "literal_error"
            for error in exc.errors(include_input=False)
        ):
            raise UnsupportedFormatError("Expected llvm-cov export JSON") from exc
        raise ArtifactError("Invalid llvm-cov export JSON") from exc
    files: list[CoverageFile] = []
    line_count = line_covered = 0
    branch_count = branch_covered = 0
    has_branches = True
    for group in report.data:
        if len(files) + len(group.files) > MAX_COVERAGE_FILES:
            raise ArtifactError("Coverage export has too many files")
        totals = group.totals
        if totals.lines.covered > totals.lines.count:
            raise ArtifactError("Covered line count exceeds total")
        line_count += totals.lines.count
        line_covered += totals.lines.covered
        if totals.branches is None:
            has_branches = False
        else:
            if totals.branches.covered > totals.branches.count:
                raise ArtifactError("Covered branch count exceeds total")
            branch_count += totals.branches.count
            branch_covered += totals.branches.covered
        for source in group.files:
            lines = source.summary.lines
            if lines.covered > lines.count:
                raise ArtifactError("Covered file line count exceeds total")
            files.append(
                CoverageFile(
                    name=_display_name(source.filename),
                    path_sha256=hashlib.sha256(source.filename.encode()).hexdigest(),
                    lines_total=lines.count,
                    lines_covered=lines.covered,
                    line_percent=_percentage(lines.covered, lines.count),
                )
            )
    files.sort(key=lambda item: (item.line_percent is None, item.line_percent or 0))
    return CoverageResult(
        llvm_export_version=report.version,
        artifact_sha256=hashlib.sha256(raw).hexdigest(),
        lines_total=line_count,
        lines_covered=line_covered,
        line_percent=_percentage(line_covered, line_count),
        branches_total=branch_count if has_branches else None,
        branches_covered=branch_covered if has_branches else None,
        branch_percent=_percentage(branch_covered, branch_count)
        if has_branches
        else None,
        files=files,
    )
