"""Terminal evidence roles, provenance, uncertainty, and output escaping."""

from io import StringIO
from pathlib import Path

from rich.console import Console

from corruptix.core.analysis import analyze_report
from corruptix.core.config import AppConfig
from corruptix.reporting.terminal import diagnostic_text, print_diagnostic_details

FIXTURES = Path(__file__).parents[1] / "fixtures"


def test_details_render_source_lines_and_separate_stack_roles() -> None:
    result = analyze_report(FIXTURES / "asan_uaf_roles.log", AppConfig())
    output = StringIO()
    console = Console(file=output, width=120, _environ={})
    print_diagnostic_details(console, result, full_stack=True)
    text = output.getvalue()
    assert "Faulting access" in text
    assert "1 byte" in text
    assert "Access stack" in text
    assert "Free stack" in text
    assert "Allocation stack" in text
    assert "Other stack frames" in text
    assert "Report line 2" in text
    assert "project/global_search.cpp:264" in text
    for item in result.report.evidence:
        assert str(item.id) in text


def test_missing_access_and_stacks_remain_unknown(tmp_path: Path) -> None:
    path = tmp_path / "incomplete.log"
    path.write_text(
        "==1==ERROR: AddressSanitizer: heap-use-after-free\n", encoding="utf-8"
    )
    result = analyze_report(path, AppConfig())
    output = StringIO()
    print_diagnostic_details(Console(file=output, width=120, _environ={}), result)
    text = output.getvalue()
    assert "UNKNOWN" in text
    assert text.count("No frames present in the parsed report.") == 3


def test_untrusted_markup_and_terminal_controls_are_not_interpreted() -> None:
    output = StringIO()
    console = Console(file=output, color_system=None, _environ={})
    console.print(diagnostic_text("[red]literal[/red]\x1b[2J\x07"))
    text = output.getvalue()
    assert "[red]literal[/red]" in text
    assert "\x1b" not in text
    assert "\x07" not in text
    assert len(diagnostic_text("x" * 10000).plain) < 550


def test_compact_stacks_prefer_source_frames_and_keep_citations() -> None:
    result = analyze_report(FIXTURES / "asan_uaf_roles.log", AppConfig())
    output = StringIO()
    print_diagnostic_details(Console(file=output, width=120, _environ={}), result)
    text = output.getvalue()
    assert "cancelled" in text
    assert "GlobalSearch::~GlobalSearch()" in text
    assert "runSlowLifecycleProbe" in text
    assert "std::atomic" not in text
    assert "pthread_create" not in text
    assert "Showing 1 of 2 frames" in text
    assert "--full-stack" in text
    source_frame = result.report.stack_frames[1]
    assert str(source_frame.evidence_id) in text
    assert "Report line 4" in text


def test_compact_fallback_keeps_top_frames_when_source_is_unknown(
    tmp_path: Path,
) -> None:
    path = tmp_path / "runtime.log"
    path.write_text(
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        + "".join(
            f"    #{i} 0x1234 in runtime_{i} (/lib/runtime.so+0x123)\n"
            for i in range(5)
        ),
        encoding="utf-8",
    )
    result = analyze_report(path, AppConfig())
    output = StringIO()
    print_diagnostic_details(Console(file=output, width=120, _environ={}), result)
    text = output.getvalue()
    assert "runtime_0" in text
    assert "runtime_2" in text
    assert "runtime_4" not in text
    assert "Showing 3 of 5 frames" in text
