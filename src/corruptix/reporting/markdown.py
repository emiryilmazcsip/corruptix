"""Render a bounded, escaped Markdown diagnostic report."""

import html
import re

from jinja2 import Environment

from corruptix.ai.models import ValidationResult
from corruptix.models.diagnostic import AnalysisResult

TEMPLATE = """# Corruptix analysis

| Field | Value |
| --- | --- |
| Artifact | {{ filename | md }} |
| SHA-256 | {{ sha256 }} |
| Format | AddressSanitizer |
| Classification | {{ classification }} |
| Reason | {{ reason | md }} |

## Evidence

{% for item in evidence -%}
- **{{ item.id }}**, line {{ item.start_line }}: {{ item.excerpt | md }}
{% endfor %}
## Stack frames

{% for frame in frames -%}
- #{{ frame.index }} {{ frame.function | md }} — {{ frame.location | md }}
  (line {{ frame.line_number }}, evidence {{ frame.evidence_id }})
{% endfor %}
"""


def _escape_markdown(value: object) -> str:
    text = html.escape(str(value if value is not None else ""), quote=True)
    text = text.replace("\r", " ").replace("\n", " ")
    return re.sub(r"([\\`*_{}\[\]()#+.!|>~-])", r"\\\1", text)


def render_markdown(result: AnalysisResult, ai: ValidationResult | None = None) -> str:
    """Render verified fields and source evidence without Markdown injection."""
    environment = Environment(autoescape=False)
    environment.filters["md"] = _escape_markdown
    template = environment.from_string(TEMPLATE)
    rendered = template.render(
        filename=result.artifact.filename,
        sha256=result.artifact.sha256,
        classification=result.finding.classification,
        reason=result.finding.reason,
        evidence=result.report.evidence,
        frames=result.report.stack_frames,
    )
    if ai is not None:
        rendered += "\n## Optional AI interpretation (unverified)\n\n"
        if ai.response is not None:
            rendered += "Hypothesis: " + _escape_markdown(ai.response.summary) + "\n"
            for claim in ai.response.claims:
                references = ", ".join(str(item) for item in claim.evidence_ids)
                label = claim.kind.replace("_", " ")
                if claim.role:
                    label = f"{claim.role} stack {label}"
                rendered += (
                    f"\n- {_escape_markdown(label)}: {_escape_markdown(claim.value)} "
                    f"(evidence ID: {references})\n"
                )
        else:
            rendered += "Local AI was unavailable or did not pass validation.\n"
    return rendered
