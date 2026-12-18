"""Evidence and classification regression tests."""

from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import ValidationError

from corruptix.core.analysis import analyze_report
from corruptix.core.config import AppConfig
from corruptix.models.diagnostic import AnalysisResult
from corruptix.parsers.asan import parse_asan
from corruptix.reporting.markdown import render_markdown

SAMPLE = Path(__file__).parents[2] / "examples/diagnostic_reports/sample.log"


def test_sample_classification_has_source_evidence() -> None:
    result = analyze_report(SAMPLE, AppConfig())
    assert result.finding.classification == "heap-use-after-free"
    assert result.report.access_kind == "READ"
    assert result.report.access_size == 4
    assert result.report.stack_frames[0].line_number == 3
    evidence = {item.id: item for item in result.report.evidence}
    assert all(item.artifact_id == result.artifact.id for item in evidence.values())
    assert evidence[result.report.stack_frames[0].evidence_id].start_line == 3
    assert set(result.finding.evidence_ids) <= evidence.keys()
    assert result.fingerprint == analyze_report(SAMPLE, AppConfig()).fingerprint


def test_unknown_when_category_or_stack_is_insufficient(tmp_path: Path) -> None:
    path = tmp_path / "report.log"
    path.write_text("==12==ERROR: AddressSanitizer: new-error\n", encoding="utf-8")
    assert analyze_report(path, AppConfig()).finding.classification == "UNKNOWN"
    path.write_text(
        "==12==ERROR: AddressSanitizer: heap-use-after-free\n", encoding="utf-8"
    )
    assert analyze_report(path, AppConfig()).finding.classification == "UNKNOWN"


def test_fingerprint_uses_stack_location(tmp_path: Path) -> None:
    path = tmp_path / "report.log"
    path.write_text(
        "==1==ERROR: AddressSanitizer: heap-use-after-free\n"
        "    #0 0x111 in check first.c:12\n",
        encoding="utf-8",
    )
    first = analyze_report(path, AppConfig())
    path.write_text(
        "==2==ERROR: AddressSanitizer: heap-use-after-free\n"
        "    #0 0x222 in check second.c:12\n",
        encoding="utf-8",
    )
    second = analyze_report(path, AppConfig())
    assert first.fingerprint != second.fingerprint


def test_markdown_escapes_untrusted_excerpt(tmp_path: Path) -> None:
    path = tmp_path / "report.log"
    path.write_text(
        "==1==ERROR: AddressSanitizer: heap-use-after-free <script>alert(1)</script>\n"
        "    #0 0x111 in check first.c:12\n",
        encoding="utf-8",
    )
    report = render_markdown(analyze_report(path, AppConfig()))
    assert "<script>" not in report
    assert "&lt;script&gt;" in report


def test_invalid_evidence_reference_is_rejected() -> None:
    result = analyze_report(SAMPLE, AppConfig())
    data = result.model_dump(mode="json")
    data["finding"]["evidence_ids"] = [str(uuid4())]
    with pytest.raises(ValidationError, match="missing evidence"):
        AnalysisResult.model_validate(data)


def test_parser_stops_at_next_asan_report(tmp_path: Path) -> None:
    path = tmp_path / "combined.log"
    path.write_text(
        "==1==ERROR: AddressSanitizer: heap-use-after-free\n"
        "    #0 0x111 in first first.c:1\n"
        "==2==ERROR: AddressSanitizer: stack-buffer-overflow\n"
        "    #0 0x222 in second second.c:2\n",
        encoding="utf-8",
    )
    result = analyze_report(path, AppConfig())
    assert result.finding.classification == "heap-use-after-free"
    assert len(result.report.stack_frames) == 1


def test_asan_frames_preserve_cxx_signatures_and_locations() -> None:
    report = parse_asan(
        "==159==ERROR: AddressSanitizer: heap-use-after-free\n"
        "    #0 0x56054bc05fe0 in std::__atomic_base<bool>::load(std::memory_order) "
        "const /usr/include/c++/15/bits/atomic_base.h:501\n"
        "    #1 0x56054bbfed03 in vedit::GlobalSearch::runScan(SearchOptions const&, "
        "unsigned long long) /vedit-build/src/global_search.cpp:330\n"
        "    #2 0x56054bc0f078 in void std::__invoke_impl<void, bool*>"
        "(bool*) /usr/include/c++/15/bits/invoke.h:76\n"
        "    #3 0x0001 in read_value example.c:12\n"
        "    #4 0x0002 in read_value C:\\Users\\emirl\\main.cpp:14\n"
        "    #5 0x0003 (/usr/lib/libc.so+0xa9513) (BuildId: abc)\n"
        "    #6 0x0004 in unresolved_function\n",
        uuid4(),
    )
    frames = report.stack_frames
    assert len(frames) == 7
    assert frames[0].function == (
        "std::__atomic_base<bool>::load(std::memory_order) const"
    )
    assert frames[0].location == "/usr/include/c++/15/bits/atomic_base.h:501"
    assert frames[1].function == (
        "vedit::GlobalSearch::runScan(SearchOptions const&, unsigned long long)"
    )
    assert frames[1].location == "/vedit-build/src/global_search.cpp:330"
    assert frames[2].function == "void std::__invoke_impl<void, bool*>(bool*)"
    assert frames[2].location == "/usr/include/c++/15/bits/invoke.h:76"
    assert frames[3].function == "read_value"
    assert frames[3].location == "example.c:12"
    assert frames[4].location == r"C:\Users\emirl\main.cpp:14"
    assert frames[5].function is None
    assert frames[5].location == "(/usr/lib/libc.so+0xa9513) (BuildId: abc)"
    assert frames[6].function == "unresolved_function"
    assert frames[6].location is None
    evidence = {item.id: item for item in report.evidence}
    assert evidence[frames[0].evidence_id].start_line == 2
