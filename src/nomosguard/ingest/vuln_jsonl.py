"""Ingest CVE/vulnerability records from a JSONL log into an evidence ledger.

Line format (one JSON object per line):
    {"component": "...", "cve": "CVE-...", "severity": "high|medium|low"}

Every accepted line becomes a "vulnerability" claim whose evidence field
is sha256:<hex> of the raw line. Same discipline as tool-call ingestion:
fail-closed parsing, precise per-record errors, idempotent re-ingestion.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..ledger import Claim, EvidenceLedger
from ..schema import RecordValidator, parse_json_record
from ._lines import IngestError, IngestResult, ingest_lines
from ._lines import line_hash as _line_hash

__all__ = ["IngestError", "IngestResult", "_line_hash", "ingest_vuln_jsonl"]

VALID_SEVERITIES = {"critical", "high", "medium", "low", "unknown"}


def parse_vuln_line(line: str, line_no: int) -> dict[str, Any]:
    """Parse and validate one JSONL CVE record. Raises IngestError.

    Messages follow the project-wide contract in `nomosguard.schema`.
    """
    where = f"line {line_no}"
    record = parse_json_record(line, where, error=IngestError)
    v = RecordValidator(record, where, error=IngestError)

    component = v.string("component")
    cve = v.pattern(
        "cve", "CVE-YYYY-NNNN",
        predicate=lambda value: re.fullmatch(r"CVE-\d{4}-\d+", value.upper()) is not None,
    )
    severity = v.enum("severity", VALID_SEVERITIES, required=False, default="unknown")
    description = v.string("description", required=False)

    payload: dict[str, Any] = {"component": component, "cve": cve, "severity": severity}
    if description is not None:
        payload["description"] = description
    return payload


def ingest_vuln_jsonl(ledger: EvidenceLedger, path: str | Path) -> IngestResult:
    """Ingest a JSONL CVE log into the ledger. Fail-closed, idempotent."""
    path = Path(path)
    if not path.is_file():
        raise IngestError(f"log file not found: {path}")

    result = IngestResult()
    seen_hashes = {
        entry.claim.evidence for entry in ledger.entries
        if entry.claim.kind == "vulnerability" and entry.claim.evidence.startswith("sha256:")
    }

    ingest_lines(
        ledger,
        path,
        result,
        seen_hashes,
        parse_vuln_line,
        lambda payload, evidence: Claim(
            kind="vulnerability", payload=payload, evidence=evidence
        ),
    )
    return result
