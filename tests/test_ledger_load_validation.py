"""Load-path claim validation (C1): a tampered file must not be accepted.

`append` refuses an unevidenced claim; `save` now re-validates on the way
out; `load` validates on the way in. The load path used to check only
that the claim had the right KEYS — so a file rewritten with a consistent
hash chain but invalid claim bodies (empty evidence, a non-dict payload,
an empty kind) loaded silently. The chain proves consistency, never
well-formedness: this suite pins the fixed behaviour.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

import pytest

from nomosguard.ledger import (
    Claim,
    EvidenceLedger,
    LedgerFileError,
    LedgerLoadReport,
    UnevidencedClaimError,
    ledger_digest,
)


def _rewrite_with_valid_chain(path: Path, claims: list[dict]) -> None:
    """Rewrite a ledger file so every hash is internally consistent.

    This is what an attacker with the file and the algorithm can do: keep
    the chain verifiable while replacing the claim bodies. The load path
    must still refuse it, because the CLAIMS are invalid.
    """
    lines = []
    prev_hash = ""
    for seq, claim in enumerate(claims, start=1):
        body = json.dumps(
            {"seq": seq, "claim": claim, "prev_hash": prev_hash},
            sort_keys=True,
            separators=(",", ":"),
        )
        entry_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
        record = {
            "seq": seq,
            "timestamp": "2026-01-01T00:00:00+00:00",
            "claim": claim,
            "entry_hash": entry_hash,
            "prev_hash": prev_hash,
        }
        lines.append(json.dumps(record, sort_keys=True))
        prev_hash = entry_hash
    header = {
        "format": "nomosguard-ledger",
        "format_version": 1,
        "entries": len(claims),
        "head_hash": prev_hash,
    }
    path.write_text(
        "\n".join([json.dumps(header, sort_keys=True)] + lines) + "\n",
        encoding="utf-8",
    )


class TestSaveValidatesEveryClaim:
    def test_save_refuses_an_invalid_claim(self):
        ledger = EvidenceLedger()
        ledger.append(Claim("tool_call", {"agent": "a", "tool": "t"}, "log line 1"))
        # forge an invalid claim straight into the in-memory chain
        from nomosguard.ledger import LedgerEntry

        forged_entry = LedgerEntry(
            seq=len(ledger.entries) + 1,
            timestamp="2026-01-01T00:00:00+00:00",
            claim=Claim("tool_call", {"agent": "b", "tool": "t"}, "  "),
            entry_hash="deadbeef",
            prev_hash=ledger.head_hash,
        )
        ledger._entries.append(forged_entry)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ledger.jsonl"
            with pytest.raises(UnevidencedClaimError):
                ledger.save(path)


class TestLoadValidatesEveryClaim:
    def _valid_claims(self) -> list[dict]:
        return [
            {"kind": "tool_call", "payload": {"agent": "a"}, "evidence": "log line 1"},
            {"kind": "tool_call", "payload": {"agent": "b"}, "evidence": "log line 2"},
        ]

    def test_valid_ledger_still_loads(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ledger.jsonl"
            ledger = EvidenceLedger()
            ledger.append(Claim("tool_call", {"agent": "a"}, "log line 1"))
            ledger.append(Claim("tool_call", {"agent": "b"}, "log line 2"))
            ledger.save(path)
            loaded = EvidenceLedger.load(path)
            assert len(loaded.entries) == 2
            ok, _ = loaded.verify()
            assert ok

    def test_self_consistent_empty_evidence_is_refused(self):
        """The exact tamper the old load path accepted."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ledger.jsonl"
            claims = self._valid_claims()
            claims[0]["evidence"] = ""
            _rewrite_with_valid_chain(path, claims)
            with pytest.raises(LedgerFileError, match="invalid claim"):
                EvidenceLedger.load(path)

    def test_self_consistent_non_dict_payload_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ledger.jsonl"
            claims = self._valid_claims()
            claims[0]["payload"] = "not-a-dict"
            _rewrite_with_valid_chain(path, claims)
            with pytest.raises(LedgerFileError, match="invalid claim"):
                EvidenceLedger.load(path)

    def test_self_consistent_empty_kind_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ledger.jsonl"
            claims = self._valid_claims()
            claims[1]["kind"] = ""
            _rewrite_with_valid_chain(path, claims)
            with pytest.raises(LedgerFileError, match="invalid claim"):
                EvidenceLedger.load(path)

    def test_whitespace_only_evidence_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ledger.jsonl"
            claims = self._valid_claims()
            claims[1]["evidence"] = "   \n  "
            _rewrite_with_valid_chain(path, claims)
            with pytest.raises(LedgerFileError, match="invalid claim"):
                EvidenceLedger.load(path)

    def test_non_string_kind_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ledger.jsonl"
            claims = self._valid_claims()
            claims[0]["kind"] = 7
            _rewrite_with_valid_chain(path, claims)
            with pytest.raises(LedgerFileError):
                EvidenceLedger.load(path)

    def test_missing_claim_field_is_still_refused(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ledger.jsonl"
            claims = self._valid_claims()
            del claims[0]["evidence"]
            _rewrite_with_valid_chain(path, claims)
            with pytest.raises(LedgerFileError, match="missing"):
                EvidenceLedger.load(path)

    def test_append_after_load_still_enforces_validation(self):
        """A loaded ledger stays closed: it cannot grow an invalid claim."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ledger.jsonl"
            ledger = EvidenceLedger()
            ledger.append(Claim("tool_call", {"agent": "a"}, "log line 1"))
            ledger.save(path)
            loaded = EvidenceLedger.load(path)
            with pytest.raises(UnevidencedClaimError):
                loaded.append(Claim("tool_call", {"agent": "b"}, ""))


class TestPinnedSnapshot:
    def test_missing_snapshot_is_typed(self, tmp_path):
        with pytest.raises(LedgerFileError, match="ledger file not found"):
            EvidenceLedger.load(tmp_path / "missing.jsonl")

    @pytest.mark.parametrize("snapshot_torn", [False, True])
    @pytest.mark.parametrize("replacement_torn", [False, True])
    @pytest.mark.parametrize("pin_replacement", [False, True])
    def test_pin_and_parse_share_snapshot_during_replacement(
        self, tmp_path, monkeypatch, snapshot_torn, replacement_torn, pin_replacement,
    ):
        path = tmp_path / "ledger.jsonl"
        replacement = tmp_path / "replacement.jsonl"
        original = EvidenceLedger()
        original.append(Claim("tool_call", {"agent": "reviewed"}, "reviewed log"))
        original.append(Claim("tool_call", {"agent": "tail"}, "reviewed tail"))
        original.save(path)
        changed = EvidenceLedger()
        changed.append(Claim("tool_call", {"agent": "replacement"}, "different log"))
        changed.append(Claim("tool_call", {"agent": "other"}, "different tail"))
        changed.save(replacement)
        if snapshot_torn:
            path.write_bytes(path.read_bytes()[:-20])
        if replacement_torn:
            replacement.write_bytes(replacement.read_bytes()[:-20])
        replacement_bytes = replacement.read_bytes()
        pin = ledger_digest(replacement if pin_replacement else path)
        # Snapshot seam: load() reads through ledger._read_bounded exactly
        # once; wrapping it simulates a replacement landing right after
        # that one snapshot read (the file is already closed by then).
        from nomosguard import ledger as ledger_module

        original_read_bounded = ledger_module._read_bounded
        reads = []

        def replace_after_read(read_path, *, what):
            raw = original_read_bounded(read_path, what=what)
            if Path(read_path) == path:
                reads.append(Path(read_path))
                if len(reads) == 1:
                    os.replace(replacement, path)
            return raw

        report = LedgerLoadReport(entries=[], header={})
        with monkeypatch.context() as patch:
            patch.setattr(ledger_module, "_read_bounded", replace_after_read)
            if pin_replacement:
                with pytest.raises(LedgerFileError, match="digest mismatch"):
                    EvidenceLedger.load(path, expected_digest=pin, report=report)
                assert report.entries == []
                assert report.dropped_tail == 0
            else:
                loaded = EvidenceLedger.load(path, expected_digest=pin, report=report)
                expected = original.export()[:1] if snapshot_torn else original.export()
                assert loaded.export() == expected
                assert loaded.verify()[0]
                assert report.entries == list(loaded.entries)
                assert report.dropped_tail == int(snapshot_torn)
                assert report.header["entries"] == len(expected)
                assert report.header["head_hash"] == loaded.head_hash
        assert reads == [path]
        assert path.read_bytes() == replacement_bytes

    @pytest.mark.parametrize("newline", [b"\n", b"\r\n", b"\r"])
    @pytest.mark.parametrize("pinned", [False, True])
    def test_unchanged_snapshot_and_newlines(self, tmp_path, newline, pinned):
        path = tmp_path / "ledger.jsonl"
        original = EvidenceLedger()
        original.append(Claim("tool_call", {"agent": "a"}, "log"))
        original.save(path)
        raw = path.read_bytes().replace(b"\r\n", b"\n")
        lf_pin = ledger_digest(path)
        path.write_bytes(raw.replace(b"\n", newline))
        pin = ledger_digest(path)
        if newline == b"\r":
            assert pin != lf_pin  # only CRLF is canonicalised for hashing
        else:
            assert pin == lf_pin
        loaded = EvidenceLedger.load(path, expected_digest=pin if pinned else None)
        assert loaded.export() == original.export()

    @pytest.mark.parametrize("pinned", [False, True])
    def test_snapshot_decode_error_retains_exception_type(self, tmp_path, pinned):
        path = tmp_path / "ledger.jsonl"
        EvidenceLedger().save(path)
        path.write_bytes(path.read_bytes() + b"\xff")
        pin = ledger_digest(path) if pinned else None
        with pytest.raises(UnicodeDecodeError):
            EvidenceLedger.load(path, expected_digest=pin)

    @pytest.mark.parametrize("pinned", [False, True])
    def test_header_refusal_precedes_later_decode_error(self, tmp_path, pinned):
        path = tmp_path / "ledger.jsonl"
        # Preserve text-stream decoding order: a bad header is refused before
        # an invalid UTF-8 byte beyond the first buffered chunk is reached.
        path.write_bytes(b"{}\n" + b" " * 16384 + b"\xff")
        pin = ledger_digest(path) if pinned else None
        with pytest.raises(LedgerFileError, match="missing nomosguard-ledger header"):
            EvidenceLedger.load(path, expected_digest=pin)

    @pytest.mark.parametrize("pinned", [False, True])
    def test_snapshot_read_error_is_typed(self, tmp_path, monkeypatch, pinned):
        path = tmp_path / "ledger.jsonl"
        EvidenceLedger().save(path)
        pin = ledger_digest(path) if pinned else None
        original_open = Path.open

        def unreadable(self, *args, **kwargs):
            if self == path:
                raise PermissionError("snapshot unreadable")
            return original_open(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", unreadable)
        with pytest.raises(LedgerFileError, match="cannot read ledger file"):
            EvidenceLedger.load(path, expected_digest=pin)

    @pytest.mark.parametrize("pin_kind,allow_torn_tail,message", [
        ("wrong", True, "digest mismatch"),
        ("matching", False, "truncated final entry"),
        ("none", True, "UNPINNED"),
    ])
    def test_torn_snapshot_refusal_controls(
        self, tmp_path, pin_kind, allow_torn_tail, message,
    ):
        path = tmp_path / "ledger.jsonl"
        original = EvidenceLedger()
        original.append(Claim("tool_call", {"agent": "a"}, "log"))
        original.save(path)
        path.write_bytes(path.read_bytes()[:-20])
        pins = {"wrong": "sha256:" + "0" * 64,
                "matching": ledger_digest(path), "none": None}
        report = LedgerLoadReport(entries=[], header={})
        with pytest.raises(LedgerFileError, match=message):
            EvidenceLedger.load(path, expected_digest=pins[pin_kind],
                                allow_torn_tail=allow_torn_tail, report=report)
        assert report.entries == []
        assert report.dropped_tail == 0


class TestWalValidatesEveryClaim:
    """The same gap on the WAL replay path (ledger_wal.recover)."""

    def test_forged_wal_record_with_invalid_claim_is_refused(self):
        from nomosguard.ledger import wal_path_for
        from nomosguard.ledger_wal import WalError

        with tempfile.TemporaryDirectory() as td:
            ledger_path = Path(td) / "ledger.jsonl"
            ledger = EvidenceLedger()
            ledger.append(Claim("tool_call", {"agent": "a"}, "log line 1"))
            ledger.save(ledger_path)

            # forge WAL records: consistent chain, empty evidence
            claims = [
                {"kind": "tool_call", "payload": {"agent": "b"}, "evidence": ""},
            ]
            lines = []
            prev_hash = ledger.head_hash
            for seq, claim in enumerate(claims, start=2):
                body = json.dumps(
                    {"seq": seq, "claim": claim, "prev_hash": prev_hash},
                    sort_keys=True,
                    separators=(",", ":"),
                )
                entry_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
                record = {
                    "seq": seq,
                    "timestamp": "2026-01-01T00:00:00+00:00",
                    "claim": claim,
                    "entry_hash": entry_hash,
                    "prev_hash": prev_hash,
                }
                lines.append(json.dumps(record, sort_keys=True))
                prev_hash = entry_hash
            wal_path_for(ledger_path).write_text(
                "\n".join(lines) + "\n", encoding="utf-8"
            )

            from nomosguard.ledger_wal import recover

            with pytest.raises(WalError, match="invalid claim"):
                recover(ledger_path)
