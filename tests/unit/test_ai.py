"""Optional AI validation and local-only provider tests."""

import json
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from pytest import MonkeyPatch

from corruptix.ai.interpret import build_prompt, interpret
from corruptix.ai.provider import AIProviderError, OllamaProvider
from corruptix.core.analysis import analyze_report
from corruptix.core.config import AppConfig

SAMPLE = Path(__file__).parents[2] / "examples/diagnostic_reports/sample.log"


class FakeProvider:
    """Capture inference arguments and return controlled model text."""

    def __init__(self, answer: str | Exception):
        self.answer = answer
        self.prompt = ""
        self.schema: dict[str, Any] = {}

    def generate(self, *, model: str, prompt: str, schema: dict[str, Any]) -> str:
        self.prompt = prompt
        self.schema = schema
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def _response(evidence_id: str, **changes: Any) -> str:
    data = {
        "classification": "heap-use-after-free",
        "summary": "The report records a heap use after free.",
        "claims": [
            {
                "kind": "access_kind",
                "value": "READ",
                "evidence_ids": [evidence_id],
            }
        ],
        "missing_information": ["allocation_site"],
    }
    data.update(changes)
    return json.dumps(data)


def test_accepts_evidence_linked_local_response() -> None:
    result = analyze_report(SAMPLE, AppConfig())
    provider = FakeProvider(_response(str(result.report.evidence[1].id)))
    checked = interpret(result, provider, model="local-test")
    assert checked.status == "accepted"
    assert checked.response is not None
    assert checked.model == "local-test"
    assert checked.prompt_version == "0.5.3"
    assert "properties" in provider.schema
    allowed = provider.schema["properties"]["missing_information"]["items"]["enum"]
    assert "access_site" not in allowed
    assert "access_address" not in allowed


def test_accepted_text_is_redacted() -> None:
    result = analyze_report(SAMPLE, AppConfig())
    answer = _response(
        str(result.report.evidence[1].id),
        summary="Report for person@example.com includes a read.",
    )
    checked = interpret(result, FakeProvider(answer), model="local-test")
    assert checked.status == "accepted"
    assert checked.response is not None
    assert "person@example.com" not in checked.response.summary


@pytest.mark.parametrize("model_label", [False, "false", None])
def test_model_cannot_mark_summary_as_verified(model_label: Any) -> None:
    result = analyze_report(SAMPLE, AppConfig())
    answer = _response(
        str(result.report.evidence[1].id), summary_hypothesis=model_label
    )
    checked = interpret(result, FakeProvider(answer), model="local-test")
    assert checked.status == "accepted"
    assert checked.response is not None
    assert checked.response.summary_hypothesis is True


def test_summary_label_does_not_bypass_claim_validation() -> None:
    result = analyze_report(SAMPLE, AppConfig())
    answer = _response(str(uuid4()), summary_hypothesis=False)
    checked = interpret(result, FakeProvider(answer), model="local-test")
    assert checked.status == "fallback"
    assert checked.response is None


@pytest.mark.parametrize(
    "answer",
    [
        lambda: _response(str(uuid4())),
        lambda: _response(str(uuid4()), classification="stack-buffer-overflow"),
        lambda: _response(str(uuid4()), summary="This is exploitable."),
        lambda: "not JSON",
    ],
)
def test_invalid_response_falls_back(answer: Any) -> None:
    result = analyze_report(SAMPLE, AppConfig())
    checked = interpret(result, FakeProvider(answer()), model="local-test")
    assert checked.status == "fallback"
    assert checked.response is None
    assert checked.issues


def test_provider_failure_falls_back() -> None:
    result = analyze_report(SAMPLE, AppConfig())
    checked = interpret(
        result, FakeProvider(AIProviderError("timeout")), model="local-test"
    )
    assert checked.status == "fallback"


def test_response_without_evidence_linked_claim_falls_back() -> None:
    result = analyze_report(SAMPLE, AppConfig())
    response = _response(str(result.report.evidence[0].id), claims=[])
    checked = interpret(result, FakeProvider(response), model="local-test")
    assert checked.status == "fallback"
    assert "AI response failed schema validation" in checked.issues


def test_invalid_json_reports_safe_error_type() -> None:
    result = analyze_report(SAMPLE, AppConfig())
    checked = interpret(result, FakeProvider('{"claims": ['), model="local-test")
    assert checked.status == "fallback"
    assert "JSON: json_invalid" in checked.issues
    assert all("claims" not in issue for issue in checked.issues)


def test_wrong_access_size_explains_rule_without_echoing_value() -> None:
    result = analyze_report(SAMPLE, AppConfig())
    response = _response(
        str(result.report.evidence[1].id),
        claims=[
            {
                "kind": "access_size",
                "value": "not-an-integer-person@example.com",
                "evidence_ids": [str(result.report.evidence[1].id)],
            }
        ],
    )
    checked = interpret(result, FakeProvider(response), model="local-test")
    assert checked.status == "fallback"
    assert any(
        "access_size requires an integer value" in issue for issue in checked.issues
    )
    assert all("person@example.com" not in issue for issue in checked.issues)


def test_known_access_details_cannot_be_called_missing() -> None:
    result = analyze_report(SAMPLE, AppConfig())
    response = _response(
        str(result.report.evidence[1].id),
        missing_information=["access_site", "access_address"],
    )
    checked = interpret(result, FakeProvider(response), model="local-test")
    assert checked.status == "fallback"
    assert len(checked.issues) == 2


def test_reported_allocation_and_free_sites_cannot_be_called_missing(
    tmp_path: Path,
) -> None:
    path = tmp_path / "uaf.log"
    path.write_text(
        "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x12345678\n"
        "READ of size 1 at 0x12345678 thread T0\n"
        + "".join(
            f"    #{index} 0x1234 in read source.cpp:{index + 1}\n"
            for index in range(25)
        )
        + "freed by thread T0 here:\n"
        "    #0 0x1235 in release memory.cpp:40\n"
        "previously allocated by thread T0 here:\n"
        "    #0 0x1236 in allocate memory.cpp:20\n",
        encoding="utf-8",
    )
    result = analyze_report(path, AppConfig())
    facts = json.loads(build_prompt(result).split("\n", 1)[1])
    assert facts["allocation_site_present"] is True
    assert facts["free_site_present"] is True
    assert len(facts["evidence"]) <= 14
    assert any("freed by thread" in item["text"] for item in facts["evidence"])
    assert any("previously allocated by" in item["text"] for item in facts["evidence"])
    assert any("release memory.cpp:40" in item["text"] for item in facts["evidence"])
    assert any("allocate memory.cpp:20" in item["text"] for item in facts["evidence"])
    provider = FakeProvider(
        _response(
            str(result.report.evidence[1].id),
            missing_information=["allocation_site", "free_site"],
        )
    )
    checked = interpret(result, provider, model="local-test")
    assert checked.status == "fallback"
    assert len(checked.issues) == 2
    allowed = provider.schema["properties"]["missing_information"]["items"]["enum"]
    assert "allocation_site" not in allowed
    assert "free_site" not in allowed


def test_overflow_does_not_request_free_site(tmp_path: Path) -> None:
    path = tmp_path / "overflow.log"
    path.write_text(
        "==2==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        "WRITE of size 524288 at 0x12345678 thread T0\n"
        "    #0 0x1234 in copy copy.cpp:10\n"
        "allocated by thread T0 here:\n"
        "    #0 0x1235 in allocate memory.cpp:20\n",
        encoding="utf-8",
    )
    result = analyze_report(path, AppConfig())
    facts = json.loads(build_prompt(result).split("\n", 1)[1])
    assert facts["allocation_site_present"] is True
    assert facts["free_site_present"] is False
    provider = FakeProvider(
        _response(
            str(result.report.evidence[1].id),
            classification="heap-buffer-overflow",
            claims=[
                {
                    "kind": "access_kind",
                    "value": "WRITE",
                    "evidence_ids": [str(result.report.evidence[1].id)],
                }
            ],
            missing_information=["allocation_site", "free_site"],
        )
    )
    checked = interpret(result, provider, model="local-test")
    assert checked.status == "fallback"
    assert len(checked.issues) == 2
    allowed = provider.schema["properties"]["missing_information"]["items"]["enum"]
    assert "allocation_site" not in allowed
    assert "free_site" not in allowed


def test_sample_rejects_previous_free_text_missing_claims() -> None:
    result = analyze_report(SAMPLE, AppConfig())
    response = _response(
        str(result.report.evidence[1].id),
        missing_information=[
            "The exact line number and file where the read operation occurs.",
            "The value of the address being accessed.",
        ],
    )
    checked = interpret(result, FakeProvider(response), model="local-test")
    assert checked.status == "fallback"


def test_prompt_redacts_private_values(tmp_path: Path) -> None:
    path = tmp_path / "private.log"
    path.write_text(
        "==1==ERROR: AddressSanitizer: heap-use-after-free "
        "person@example.com token=secret123 192.168.1.2\n"
        "    #0 0x12345678 in read C:\\Users\\alice\\main.cpp:3\n",
        encoding="utf-8",
    )
    prompt = build_prompt(analyze_report(path, AppConfig()))
    for private in ("person@example.com", "secret123", "192.168.1.2", "alice"):
        assert private not in prompt


def test_provider_rejects_nonlocal_url() -> None:
    with pytest.raises(ValueError, match="loopback"):
        OllamaProvider("https://example.com:11434")


def test_ai_only_prompt_uses_header_without_deterministic_label() -> None:
    result = analyze_report(SAMPLE, AppConfig())
    prompt = build_prompt(result, include_classification=False)
    facts = json.loads(prompt.split("\n", 1)[1])
    assert "classification" not in facts
    assert "Choose classification from the AddressSanitizer ERROR header" in prompt


def test_ollama_request_uses_structured_local_api(monkeypatch: MonkeyPatch) -> None:
    original_client = httpx.Client

    def handle(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "http://127.0.0.1:11434/api/generate"
        body = json.loads(request.content)
        assert body["stream"] is False
        assert body["model"] == "local-test"
        assert body["format"] == "json"
        assert body["options"]["num_predict"] == 768
        assert "tools" not in body
        return httpx.Response(200, json={"response": "{}"})

    def client_factory(**kwargs: Any) -> httpx.Client:
        assert kwargs["trust_env"] is False
        assert kwargs["timeout"] == 120
        return original_client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr("corruptix.ai.provider.httpx.Client", client_factory)
    provider = OllamaProvider()
    answer = provider.generate(
        model="local-test",
        prompt="evidence",
        schema={"type": "object", "properties": {"claims": {"type": "array"}}},
    )
    assert answer == "{}"


def test_ollama_timeout_raises_safe_provider_error(monkeypatch: MonkeyPatch) -> None:
    original_client = httpx.Client

    def handle(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated slow local model", request=request)

    def client_factory(**kwargs: Any) -> httpx.Client:
        return original_client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr("corruptix.ai.provider.httpx.Client", client_factory)
    with pytest.raises(AIProviderError, match="Local Ollama request timed out"):
        OllamaProvider().generate(model="local-test", prompt="evidence", schema={})
