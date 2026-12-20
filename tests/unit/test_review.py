"""Human review packet privacy and source-link behavior."""

from pathlib import Path

from corruptix.ai.models import AIClaim, AIResponse, ValidationResult
from corruptix.core.analysis import analyze_report
from corruptix.core.config import AppConfig
from corruptix.reporting.review import build_review_packet


def test_review_packet_redacts_cited_private_path(tmp_path: Path) -> None:
    path = tmp_path / "private.log"
    path.write_text(
        "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x12345678\n"
        "READ of size 1 at 0x12345678 thread T0\n"
        "    #0 0x1234 in read_value /home/alice/private.cpp:12\n",
        encoding="utf-8",
    )
    result = analyze_report(path, AppConfig())
    frame_evidence = result.report.evidence[2]
    checked = ValidationResult(
        status="accepted",
        model="local-test",
        response=AIResponse(
            classification="heap-use-after-free",
            summary="The report records a use after free.",
            claims=[
                AIClaim(
                    kind="frame_function",
                    value="read_value",
                    role="access",
                    evidence_ids=[frame_evidence.id],
                )
            ],
        ),
    )
    packet = build_review_packet(result, checked)
    excerpt = packet["claims"][0]["excerpt"]
    assert "alice" not in excerpt
    assert "[PATH]" in excerpt
    assert packet["claims"][0]["source_line"] == 3
