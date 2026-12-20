"""Read-only LLVM coverage export validation."""

import json
from pathlib import Path

import pytest
from pytest import MonkeyPatch

from corruptix.core.exceptions import ArtifactError, UnsupportedFormatError
from corruptix.coverage.llvm import analyze_llvm_coverage


def _export() -> dict[str, object]:
    return {
        "type": "llvm.coverage.json.export",
        "version": "2.0.1",
        "data": [
            {
                "files": [
                    {
                        "filename": "/home/alice/project/first.cpp",
                        "summary": {"lines": {"count": 6, "covered": 4}},
                    },
                    {
                        "filename": "C:\\Users\\alice\\project\\second.cpp",
                        "summary": {"lines": {"count": 4, "covered": 3}},
                    },
                ],
                "totals": {
                    "lines": {"count": 10, "covered": 7},
                    "branches": {"count": 4, "covered": 2},
                },
            }
        ],
    }


def test_llvm_coverage_counts_and_path_privacy(tmp_path: Path) -> None:
    path = tmp_path / "coverage.json"
    path.write_text(json.dumps(_export()), encoding="utf-8")
    result = analyze_llvm_coverage(path)
    assert result.lines_total == 10
    assert result.lines_covered == 7
    assert result.line_percent == 70.0
    assert result.llvm_export_version == "2.0.1"
    assert result.branch_percent == 50.0
    assert {item.name for item in result.files} == {"first.cpp", "second.cpp"}
    assert "alice" not in result.model_dump_json()
    assert len(result.artifact_sha256) == 64


def test_llvm_coverage_rejects_bad_counts_and_format(tmp_path: Path) -> None:
    path = tmp_path / "coverage.json"
    report = _export()
    report["type"] = "other"
    path.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(UnsupportedFormatError):
        analyze_llvm_coverage(path)
    report = _export()
    report["data"][0]["totals"]["lines"]["covered"] = 11  # type: ignore[index]
    path.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ArtifactError, match="Covered line count"):
        analyze_llvm_coverage(path)


def test_llvm_coverage_rejects_symlink_and_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "coverage.json"
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(ArtifactError, match="Invalid llvm-cov"):
        analyze_llvm_coverage(path)
    link = tmp_path / "link.json"
    try:
        link.symlink_to(path)
    except PermissionError:
        pytest.skip("Symbolic link creation is unavailable")
    with pytest.raises(ArtifactError, match="Symbolic links"):
        analyze_llvm_coverage(link)


def test_llvm_coverage_rejects_oversized_input(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    path = tmp_path / "large.json"
    path.write_text(json.dumps(_export()), encoding="utf-8")
    monkeypatch.setattr("corruptix.coverage.llvm.MAX_COVERAGE_BYTES", 32)
    with pytest.raises(ArtifactError, match="exceeds"):
        analyze_llvm_coverage(path)


def test_llvm_coverage_rejects_invalid_unicode_filename(tmp_path: Path) -> None:
    report = _export()
    report["data"][0]["files"][0]["filename"] = "\ud800"  # type: ignore[index]
    path = tmp_path / "coverage.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ArtifactError, match="Invalid llvm-cov"):
        analyze_llvm_coverage(path)
