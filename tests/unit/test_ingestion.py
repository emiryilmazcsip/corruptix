"""Safety and format detection tests."""

import hashlib
from pathlib import Path

import pytest

from corruptix.core.analysis import analyze_artifact
from corruptix.core.config import AppConfig
from corruptix.core.exceptions import (
    ArtifactError,
    MalformedDiagnosticError,
    UnsupportedFormatError,
)

SAMPLE = Path(__file__).parents[2] / "examples/diagnostic_reports/sample.log"
FIXTURES = Path(__file__).parents[1] / "fixtures"


def test_sample_has_hash_and_detected_format() -> None:
    original = SAMPLE.read_bytes()
    artifact = analyze_artifact(SAMPLE, AppConfig())
    assert artifact.format == "addresssanitizer"
    assert artifact.size_bytes == SAMPLE.stat().st_size
    assert artifact.sha256 == hashlib.sha256(original).hexdigest()
    assert SAMPLE.read_bytes() == original


@pytest.mark.parametrize(
    ("contents", "message"),
    [
        (b"", "empty"),
        (b"\xff", "UTF-8"),
        (b"abc\x00def", "NUL"),
    ],
)
def test_rejected_text(tmp_path: Path, contents: bytes, message: str) -> None:
    path = tmp_path / "input.log"
    path.write_bytes(contents)
    with pytest.raises(ArtifactError, match=message):
        analyze_artifact(path, AppConfig())


def test_nonexistent_file(tmp_path: Path) -> None:
    with pytest.raises(ArtifactError, match="does not exist"):
        analyze_artifact(tmp_path / "missing.log", AppConfig())


def test_oversized_file(tmp_path: Path) -> None:
    path = tmp_path / "large.log"
    path.write_bytes(b"x" * 101)
    with pytest.raises(ArtifactError, match="exceeds"):
        analyze_artifact(path, AppConfig(max_artifact_bytes=100))


def test_symlink_file_and_parent(tmp_path: Path) -> None:
    target = tmp_path / "target.log"
    target.write_bytes(SAMPLE.read_bytes())
    link = tmp_path / "link.log"
    try:
        link.symlink_to(target)
    except PermissionError:
        pytest.skip("Symbolic link creation is unavailable")
    with pytest.raises(ArtifactError, match="Symbolic links"):
        analyze_artifact(link, AppConfig())
    directory = tmp_path / "directory"
    directory.mkdir()
    (directory / "sample.log").write_bytes(SAMPLE.read_bytes())
    parent_link = tmp_path / "directory_link"
    try:
        parent_link.symlink_to(directory, target_is_directory=True)
    except PermissionError:
        pytest.skip("Directory symbolic link creation is unavailable")
    with pytest.raises(ArtifactError, match="Symbolic links"):
        analyze_artifact(parent_link / "sample.log", AppConfig())


def test_unsupported_and_malformed_reports() -> None:
    with pytest.raises(UnsupportedFormatError):
        analyze_artifact(FIXTURES / "unsupported.log", AppConfig())
    with pytest.raises(MalformedDiagnosticError):
        analyze_artifact(FIXTURES / "malformed_asan.log", AppConfig())
