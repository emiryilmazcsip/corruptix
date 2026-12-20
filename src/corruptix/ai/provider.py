"""Replaceable local inference provider and Ollama implementation."""

import json
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx


class AIProviderError(Exception):
    """Local model inference failed safely."""


class AIProvider(Protocol):
    """Backend contract used by the interpretation workflow."""

    def generate(self, *, model: str, prompt: str, schema: dict[str, Any]) -> str:
        """Return one JSON response string."""
        ...


class OllamaProvider:
    """Call only a loopback Ollama HTTP endpoint without tools or file access."""

    def __init__(self, base_url: str = "http://127.0.0.1:11434", timeout: float = 120):
        parts = urlsplit(base_url)
        if (
            parts.scheme != "http"
            or parts.hostname not in {"localhost", "127.0.0.1", "::1"}
            or parts.username
            or parts.password
            or parts.path not in {"", "/"}
            or parts.query
            or parts.fragment
            or parts.port is None
        ):
            raise ValueError("Ollama URL must be an HTTP loopback host with a port")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def generate(self, *, model: str, prompt: str, schema: dict[str, Any]) -> str:
        """Request bounded JSON; the caller validates the full response schema."""
        payload = {
            "model": model,
            "prompt": prompt,
            # Nested schema grammars can stall small local models. Request basic
            # JSON mode and validate the supplied full schema after inference.
            "format": "json",
            "stream": False,
            "options": {"temperature": 0, "num_predict": 768},
        }
        try:
            with httpx.Client(timeout=self.timeout, trust_env=False) as client:
                with client.stream(
                    "POST", f"{self.base_url}/api/generate", json=payload
                ) as response:
                    response.raise_for_status()
                    chunks: list[bytes] = []
                    total = 0
                    for chunk in response.iter_bytes():
                        total += len(chunk)
                        if total > 128 * 1024:
                            raise AIProviderError("Ollama response exceeds size limit")
                        chunks.append(chunk)
            envelope = json.loads(b"".join(chunks))
            if not isinstance(envelope, dict):
                raise AIProviderError("Ollama returned an invalid envelope")
            content = envelope.get("response")
            if not isinstance(content, str) or len(content) > 64 * 1024:
                raise AIProviderError("Ollama returned an invalid response")
            return content
        except httpx.TimeoutException as exc:
            raise AIProviderError("Local Ollama request timed out") from exc
        except httpx.HTTPStatusError as exc:
            raise AIProviderError(
                f"Local Ollama returned HTTP {exc.response.status_code}"
            ) from exc
        except httpx.RequestError as exc:
            raise AIProviderError("Cannot connect to local Ollama") from exc
        except (ValueError, UnicodeError) as exc:
            raise AIProviderError("Local Ollama returned invalid JSON") from exc
