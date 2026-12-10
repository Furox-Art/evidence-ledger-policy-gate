"""Shared bounded line iteration and per-record accounting for ingest.

Every adapter reads its log the same safe way: binary bounded reads (one
physical line at a time, capped), strict per-line UTF-8 decoding, and
precise per-record rejections. A multi-gigabyte single-line file or an
invalid-UTF-8 line must reject that record — never OOM the process or
crash the whole ingest losing the accepted prefix.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..ledger import Claim, EvidenceLedger, UnevidencedClaimError

#: Hard cap on one raw log line read into memory (newline included).
MAX_INGEST_LINE_BYTES = 1024 * 1024


class IngestError(ValueError):
    """Raised when a record cannot be ingested (malformed, missing fields)."""


@dataclass
class IngestResult:
    """The outcome of ingesting one file.

    `accepted` and `rejected` are per-record; `rejected` entries carry the
    1-based line number and the precise reason. Nothing is silently
    skipped — the counts always add up to the number of non-empty lines.
    """

    accepted: int = 0
    duplicates: int = 0
    rejected: list[dict[str, Any]] = field(default_factory=list)
    total_lines: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "duplicates": self.duplicates,
            "rejected": self.rejected,
            "total_lines": self.total_lines,
        }


def line_hash(raw_line: str) -> str:
    """Deterministic SHA-256 of a raw log line (the evidence citation)."""
    return "sha256:" + hashlib.sha256(raw_line.encode("utf-8")).hexdigest()


def iter_text_lines(
    path: Path,
) -> Iterator[tuple[int, str | None, str | None]]:
    """Yield ``(lineno, line, error)`` per physical line, memory-bounded.

    Exactly one of ``line``/``error`` is set. Oversize lines are drained
    to their newline so the next iteration starts at a real boundary.
    """
    lineno = 0
    with path.open("rb") as fh:
        while True:
            raw = fh.readline(MAX_INGEST_LINE_BYTES + 1)
            if not raw:
                break
            lineno += 1
            if len(raw) > MAX_INGEST_LINE_BYTES:
                while not raw.endswith(b"\n"):
                    nxt = fh.readline(MAX_INGEST_LINE_BYTES + 1)
                    if not nxt:
                        break
                    raw = nxt
                yield lineno, None, (
                    f"line exceeds the maximum size of {MAX_INGEST_LINE_BYTES} bytes"
                )
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                yield lineno, None, "line is not valid UTF-8"
                continue
            yield lineno, text.rstrip("\n").rstrip("\r"), None


def ingest_lines(
    ledger: EvidenceLedger,
    path: Path,
    result: IngestResult,
    seen_hashes: set[str],
    parse_line: Callable[[str, int], dict[str, Any]],
    make_claim: Callable[[dict[str, Any], str], Claim],
) -> None:
    """Run one adapter's per-record loop with shared accounting.

    Parse refusals (``IngestError``) and claim refusals
    (``UnevidencedClaimError``, e.g. an over-deep payload the parser
    accepted but the ledger refuses) reject only their own line; the
    accepted prefix is never lost to a later bad record.
    """
    for line_no, line, line_error in iter_text_lines(path):
        if line_error is not None:
            result.total_lines += 1
            result.rejected.append({"line": line_no, "reason": line_error})
            continue
        assert line is not None
        if not line.strip():
            continue
        result.total_lines += 1
        try:
            payload = parse_line(line, line_no)
        except IngestError as exc:
            result.rejected.append({"line": line_no, "reason": str(exc)})
            continue
        evidence = line_hash(line)
        if evidence in seen_hashes:
            result.duplicates += 1
            continue
        try:
            ledger.append(make_claim(payload, evidence))
        except UnevidencedClaimError as exc:
            result.rejected.append({"line": line_no, "reason": str(exc)})
            continue
        seen_hashes.add(evidence)
        result.accepted += 1
