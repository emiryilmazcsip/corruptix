"""Regression checks for typed AI claims and stack roles."""

import json
from pathlib import Path
from typing import Any

from corruptix.ai.interpret import build_prompt, interpret
from corruptix.core.analysis import analyze_report
from corruptix.core.config import AppConfig
from corruptix.reporting.markdown import render_markdown

FIXTURES = Path(__file__).parents[1] / "fixtures"
UAF = FIXTURES / "asan_uaf_roles.log"
OVERFLOW = FIXTURES / "asan_overflow_roles.log"


class StaticProvider:
    """Return a controlled structured response without an inference service."""

    def __init__(self, response: dict[str, Any]) -> None:
        self.response = response

    def generate(self, *, model: str, prompt: str, schema: dict[str, Any]) -> str:
        return json.dumps(self.response)


def _response(classification: str, claims: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "classification": classification,
        "summary": "The report contains a memory diagnostic.",
        "claims": claims,
        "missing_information": ["reproducer"],
    }


def test_parser_labels_access_free_allocation_and_other_frames() -> None:
    uaf = analyze_report(UAF, AppConfig())
    overflow = analyze_report(OVERFLOW, AppConfig())
    assert [frame.role for frame in uaf.report.stack_frames] == [
        "access",
        "access",
        "free",
        "free",
        "allocation",
        "allocation",
        "other",
    ]
    assert [frame.role for frame in overflow.report.stack_frames] == [
        "access",
        "access",
        "allocation",
        "allocation",
    ]
    assert uaf.report.stack_frames[0].function == (
        "std::atomic<bool>::load(std::memory_order) const"
    )


def test_matching_typed_claims_are_accepted_and_rendered() -> None:
    result = analyze_report(UAF, AppConfig())
    evidence = result.report.evidence
    header = evidence[0]
    access = evidence[1]
    free = next(frame for frame in result.report.stack_frames if frame.role == "free")
    claims = [
        {
            "kind": "diagnostic_category",
            "value": "heap-use-after-free",
            "evidence_ids": [str(header.id)],
        },
        {
            "kind": "access_kind",
            "value": "READ",
            "evidence_ids": [str(access.id)],
        },
        {
            "kind": "access_size",
            "value": 1,
            "evidence_ids": [str(access.id)],
        },
        {
            "kind": "frame_function",
            "value": free.function,
            "role": "free",
            "evidence_ids": [str(free.evidence_id)],
        },
    ]
    checked = interpret(
        result,
        StaticProvider(_response("heap-use-after-free", claims)),
        model="local-test",
    )
    assert checked.status == "accepted"
    assert checked.response is not None
    assert checked.response.claims[2].value == 1
    rendered = render_markdown(result, checked)
    assert "free stack frame function" in rendered
    assert "Hypothesis:" in rendered


def test_wrong_citation_value_and_stack_role_fall_back() -> None:
    result = analyze_report(UAF, AppConfig())
    header, access = result.report.evidence[:2]
    access_frame = result.report.stack_frames[1]
    cases = [
        (
            {"kind": "access_kind", "value": "READ", "evidence_ids": [str(header.id)]},
            "wrong evidence type",
        ),
        (
            {"kind": "access_size", "value": 2, "evidence_ids": [str(access.id)]},
            "contradicts extracted evidence",
        ),
        (
            {
                "kind": "frame_function",
                "value": "cancelled",
                "role": "free",
                "evidence_ids": [str(access_frame.evidence_id)],
            },
            "wrong role or evidence",
        ),
        (
            {
                "kind": "frame_location",
                "value": "project/global_search.cpp:19",
                "role": "access",
                "evidence_ids": [str(access_frame.evidence_id)],
            },
            "contradicts extracted evidence",
        ),
    ]
    for claim, reason in cases:
        checked = interpret(
            result,
            StaticProvider(_response("heap-use-after-free", [claim])),
            model="local-test",
        )
        assert checked.status == "fallback"
        assert any(reason in issue for issue in checked.issues)


def test_previous_free_text_claim_schema_is_rejected() -> None:
    result = analyze_report(OVERFLOW, AppConfig())
    response = _response(
        "heap-buffer-overflow",
        [
            {
                "text": "The container object itself was allocated.",
                "evidence_ids": [str(result.report.evidence[0].id)],
            }
        ],
    )
    checked = interpret(result, StaticProvider(response), model="local-test")
    assert checked.status == "fallback"
    assert "AI response failed schema validation" in checked.issues


def test_hybrid_candidates_are_bounded_and_cited() -> None:
    result = analyze_report(UAF, AppConfig())
    facts = json.loads(build_prompt(result).split("\n", 1)[1])
    shown = {item["id"] for item in facts["evidence"]}
    assert len(facts["evidence"]) <= 20
    assert len(facts["candidate_claims"]) <= 16
    assert all(claim["evidence_ids"][0] in shown for claim in facts["candidate_claims"])
    assert any(claim["role"] == "free" for claim in facts["candidate_claims"])
    assert any(claim["role"] == "allocation" for claim in facts["candidate_claims"])
    independent = json.loads(
        build_prompt(result, include_classification=False).split("\n", 1)[1]
    )
    assert "classification" not in independent
    assert "candidate_claims" not in independent
