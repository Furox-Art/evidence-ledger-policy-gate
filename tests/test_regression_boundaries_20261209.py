"""Regression tests for gate/ledger/export boundary leaks found in the code scan."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from nomosguard.containment import ContainmentCommand, Executor
from nomosguard.digest_pins import DigestPinError, resolve_digest_pin
from nomosguard.evidence_export import ExportError, export_bundle, verify_export_bundle
from nomosguard.gate import Decision, GateDenied, PolicyGate, PolicyRule
from nomosguard.ledger import Claim, EvidenceLedger, LedgerFileError, _strict_loads


def _rule(decision: object) -> PolicyRule:
    return PolicyRule(name="r1", match_relation="rel", decision=decision)  # type: ignore[arg-type]


def test_policy_gate_rejects_bogus_rule_decision_at_construction() -> None:
    with pytest.raises(GateDenied, match="bogus"):
        PolicyGate([_rule("bogus")])


def test_policy_gate_normalizes_string_decision() -> None:
    gate = PolicyGate([_rule("BLOCK")])
    assert gate.policy_rules[0].decision is Decision.BLOCK


def _claim(payload: dict) -> Claim:
    return Claim(kind="tool_call", payload=payload, evidence="log line")


def test_claim_payload_is_copied_on_construction() -> None:
    payload = {"agent": "a", "nested": {"x": 1}}
    claim = _claim(payload)
    payload["agent"] = "MUTATED"
    payload["nested"]["x"] = 99
    assert claim.payload == {"agent": "a", "nested": {"x": 1}}


def test_appended_claim_survives_caller_mutation(tmp_path: Path) -> None:
    ledger = EvidenceLedger()
    payload = {"agent": "a"}
    ledger.append(Claim(kind="tool_call", payload=payload, evidence="log line"))
    payload["agent"] = "MUTATED"
    ok, detail = ledger.verify()
    assert ok, detail


def _write_ledger(tmp_path: Path, payload_text: str) -> Path:
    path = tmp_path / "ledger.jsonl"
    path.write_text(payload_text, encoding="utf-8")
    return path


def test_load_rejects_boolean_format_version(tmp_path: Path) -> None:
    path = _write_ledger(tmp_path, '{"format": "nomosguard-ledger", "format_version": true}\n')
    with pytest.raises(LedgerFileError, match="format version"):
        EvidenceLedger.load(path)


def test_load_rejects_unknown_claim_fields(tmp_path: Path) -> None:
    ledger = EvidenceLedger()
    ledger.append(_claim({"agent": "a"}))
    path = tmp_path / "ledger.jsonl"
    ledger.save(path)
    lines = path.read_text(encoding="utf-8").splitlines()
    header, entry = lines[0], json.loads(lines[1])
    entry["claim"]["evil"] = 1
    path.write_text(header + "\n" + json.dumps(entry) + "\n", encoding="utf-8")
    with pytest.raises(LedgerFileError, match="unknown field"):
        EvidenceLedger.load(path)


def _bundle() -> dict:
    ledger = EvidenceLedger()
    ledger.append(_claim({"agent": "a"}))
    return export_bundle(ledger)


def test_verify_export_rejects_impossible_timestamp() -> None:
    bundle = _bundle()
    bundle["metadata"]["timestamps"]["1"] = "2026-13-45T99:99:99Z"
    with pytest.raises(ExportError, match="timestamp"):
        verify_export_bundle(bundle)


def test_verify_export_rejects_unknown_top_and_metadata_fields() -> None:
    bundle = _bundle()
    bundle["evil_top"] = 1
    with pytest.raises(ExportError, match="unknown"):
        verify_export_bundle(bundle)
    bundle = _bundle()
    bundle["metadata"]["evil_meta"] = 1
    with pytest.raises(ExportError, match="unknown"):
        verify_export_bundle(bundle)


def test_verify_export_rejects_boolean_format_version() -> None:
    bundle = _bundle()
    bundle["format_version"] = True
    with pytest.raises(ExportError, match="format version"):
        verify_export_bundle(bundle)


def test_resolve_digest_pin_missing_manifest_is_digest_error(tmp_path: Path) -> None:
    with pytest.raises(DigestPinError, match="cannot be read"):
        resolve_digest_pin(f"@{tmp_path / 'missing.txt'}")


def test_resolve_digest_pin_normalizes_case() -> None:
    upper = "sha256:" + "A" * 64
    assert resolve_digest_pin(upper) == "sha256:" + "a" * 64


def test_strict_loads_rejects_deep_nesting_as_value_error() -> None:
    with pytest.raises(ValueError, match="nesting"):
        _strict_loads("[" * 5000 + "]" * 5000)


def test_executor_rejects_empty_argv_without_raising() -> None:
    ex = Executor(allowlist=("",), enabled=True)
    cmd = ContainmentCommand(
        argv=(), description="d", decision="BLOCK", subject="s",
        policy_rule="p", chain=(), reversible=False,
    )
    result = ex.execute(cmd)
    assert result["executed"] is False


def test_add_fact_unions_sources_for_same_key() -> None:
    from nomosguard.rules import Fact, RuleEngine

    engine = RuleEngine()
    engine.add_fact(Fact("a", "rel", "b", ("kindA",)))
    engine.add_fact(Fact("a", "rel", "b", ("kindB",)))
    assert engine.facts[0].sources == ("kindA", "kindB")


def test_derive_unions_sources_when_head_is_existing_fact() -> None:
    from nomosguard.rules import Fact, Pattern, Rule, RuleEngine

    engine = RuleEngine([Rule(
        name="r",
        body=(Pattern("?s", "base_rel", "?o"),),
        head=Pattern("?s", "derived_rel", "?o"),
    )])
    engine.add_fact(Fact("a", "base_rel", "b", ("body_kind",)))
    engine.add_fact(Fact("a", "derived_rel", "b", ("base_kind",)))
    engine.derive()
    derived = next(f for f in engine.facts if f.relation == "derived_rel")
    assert derived.sources == ("base_kind", "body_kind")


def test_derive_new_facts_counts_only_this_run() -> None:
    from nomosguard.rules import Fact, Pattern, Rule, RuleEngine

    engine = RuleEngine([Rule(
        name="r",
        body=(Pattern("?s", "base_rel", "?o"),),
        head=Pattern("?s", "derived_rel", "?o"),
    )])
    engine.add_fact(Fact("a", "base_rel", "b", ("body_kind",)))
    assert engine.derive()["new_facts"] == 1
    assert engine.derive()["new_facts"] == 0


def test_tracker_binds_derived_fact_by_key_not_repr() -> None:
    from nomosguard.hypothesis import HypothesisTracker
    from nomosguard.rules import Fact, Pattern, Rule, RuleEngine

    engine = RuleEngine([Rule(
        name="r",
        body=(Pattern("?s", "body_rel", "?o"),),
        head=Pattern("a", "r-> b -rel", "o"),
    )])
    engine.add_fact(Fact("a -r-> b", "rel", "o", ("decoy_kind",)))
    engine.add_fact(Fact("a", "r-> b -rel", "o", ("base_kind",)))
    engine.add_fact(Fact("s", "body_rel", "o", ("body_kind",)))
    engine.derive()
    tracker = HypothesisTracker.from_engine(engine)
    keys = [h.fact.key for h in tracker.hypotheses]
    assert ("a", "r-> b -rel", "o") in keys
    assert ("a -r-> b", "rel", "o") not in keys

