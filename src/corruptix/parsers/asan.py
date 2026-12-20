"""Source-line-preserving parser for common ASan text reports."""

import re
from typing import Literal, cast
from uuid import UUID

from corruptix.models.diagnostic import DiagnosticReport, FrameRole, StackFrame
from corruptix.models.evidence import EvidenceItem

HEADER = re.compile(r"^==\d+==ERROR: AddressSanitizer: (?P<category>[\w-]+)\b")
ACCESS = re.compile(r"^(?P<kind>READ|WRITE) of size (?P<size>\d+)\b")
SITE_SECTION = re.compile(
    r"^(?P<kind>freed by|previously allocated by|allocated by)\b.*\bhere:$"
)
OTHER_SECTION = re.compile(r"^Thread T\d+ created by .*\bhere:$")
FRAME = re.compile(
    r"^\s*#(?P<index>\d+)\s+(?P<address>0x[0-9a-fA-F]+)"
    r"(?:\s+(?P<details>.+))?$"
)
LOCATION_START = re.compile(
    r"\s+(?=(?:/|\.\.?[\\/]|[A-Za-z]:[\\/]"
    r"|[^\s()]+:\d+(?::\d+)?(?:\s|$)"
    r"|\([^)]*\+0x[0-9a-fA-F]+\)))"
)


def _frame_details(details: str | None) -> tuple[str | None, str | None]:
    if details is None:
        return None, None
    if not details.startswith("in "):
        return None, details
    symbol = details[3:]
    location = LOCATION_START.search(symbol)
    if location is None:
        return symbol, None
    return symbol[: location.start()], symbol[location.end() :]


def parse_asan(text: str, artifact_id: UUID) -> DiagnosticReport:
    """Extract a header, access line, and frames with line provenance."""
    category = ""
    access_kind = None
    access_size = None
    frames: list[StackFrame] = []
    evidence: list[EvidenceItem] = []
    role: FrameRole = "access"
    for number, line in enumerate(text.splitlines(), 1):
        header = HEADER.match(line)
        if not category:
            if header:
                category = header["category"]
                evidence.append(
                    EvidenceItem(
                        artifact_id=artifact_id,
                        start_line=number,
                        end_line=number,
                        observation="ASan error category",
                        excerpt=line,
                    )
                )
                continue
        elif header:
            break  # One artifact can contain multiple reports; analyze the first.
        if not category:
            continue
        access = ACCESS.match(line)
        if access and access_kind is None:
            access_kind = cast(Literal["READ", "WRITE"], access["kind"])
            access_size = int(access["size"])
            evidence.append(
                EvidenceItem(
                    artifact_id=artifact_id,
                    start_line=number,
                    end_line=number,
                    observation="Memory access",
                    excerpt=line,
                )
            )
        section = SITE_SECTION.match(line)
        if section:
            role = "free" if section["kind"] == "freed by" else "allocation"
            observation = (
                "Free stack" if section["kind"] == "freed by" else "Allocation stack"
            )
            evidence.append(
                EvidenceItem(
                    artifact_id=artifact_id,
                    start_line=number,
                    end_line=number,
                    observation=observation,
                    excerpt=line,
                )
            )
        elif OTHER_SECTION.match(line):
            role = "other"
        frame = FRAME.match(line)
        if frame and len(frames) < 64:
            function, location = _frame_details(frame["details"])
            item = EvidenceItem(
                artifact_id=artifact_id,
                start_line=number,
                end_line=number,
                observation="Stack frame",
                excerpt=line,
            )
            evidence.append(item)
            frames.append(
                StackFrame(
                    index=int(frame["index"]),
                    role=role,
                    address=frame["address"],
                    function=function,
                    location=location,
                    line_number=number,
                    evidence_id=item.id,
                )
            )
    return DiagnosticReport(
        artifact_id=artifact_id,
        raw_category=category,
        access_kind=access_kind,
        access_size=access_size,
        stack_frames=frames,
        evidence=evidence,
    )
