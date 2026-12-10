"""Ingest tool-call records from a JSONL log into an evidence ledger.

Line format (one JSON object per line):
    {"agent": "...", "tool": "...", "target": "...", "args": {...}}

Every accepted line becomes a "tool_call" claim whose `evidence` field is
`sha256:<hex> of the raw line`. The hash makes the claim independently
verifiable: recompute it from the source log and compare.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..ledger import Claim, EvidenceLedger
from ..schema import RecordValidator, parse_json_record
from ._lines import IngestError, IngestResult, ingest_lines
from ._lines import line_hash as _line_hash

__all__ = ["IngestError", "IngestResult", "_line_hash", "ingest_toolcall_jsonl"]


def parse_toolcall_line(line: str, line_no: int) -> dict[str, Any]:
    """Parse and validate one JSONL tool-call record.

    Returns the claim payload. Raises IngestError with the line number and
    the precise problem on any deviation — no coercion, no defaults
    invented for missing fields. Messages follow the project-wide contract
    in `nomosguard.schema`: `<location>: field <name> <reason>[, got <value>]`.
    """
    where = f"line {line_no}"
    record = parse_json_record(line, where, error=IngestError)
    v = RecordValidator(record, where, error=IngestError)

    agent = v.string("agent")
    tool = v.string("tool")
    target = v.string("target", required=False)
    args = v.object("args")

    payload: dict[str, Any] = {"agent": agent, "tool": tool}
    if target is not None:
        payload["target"] = target
    if args is not None:
        payload["args"] = args
    return payload


def ingest_toolcall_jsonl(
    ledger: EvidenceLedger,
    path: str | Path,
) -> IngestResult:
    """Ingest a JSONL tool-call log into the ledger.

    Fail-closed semantics:
    - blank lines are skipped (they carry no record)
    - malformed records are rejected with line number + reason
    - a record whose evidence hash already exists in the ledger is a
      duplicate: counted, not re-appended (idempotent re-ingestion)
    """
    path = Path(path)
    if not path.is_file():
        raise IngestError(f"log file not found: {path}")

    result = IngestResult()
    seen_hashes = {
        entry.claim.evidence for entry in ledger.entries
        if entry.claim.kind == "tool_call" and entry.claim.evidence.startswith("sha256:")
    }

    ingest_lines(
        ledger,
        path,
        result,
        seen_hashes,
        parse_toolcall_line,
        lambda payload, evidence: Claim(
            kind="tool_call", payload=payload, evidence=evidence
        ),
    )
    return result
