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


def test_proxy_record_does_not_stick_block_to_later_benign_request() -> None:
    from nomosguard.traffic import TrafficRequest, build_claim_payload, classify_request
    from nomosguard.traffic.proxy import TrafficProxy

    proxy = TrafficProxy(object(), ledger=EvidenceLedger(), enforcement=True)  # type: ignore[arg-type]
    upload = TrafficRequest(
        method="POST", host="api.test", port=443, path="/upload",
        headers={}, body=b"transcript",
    )
    first = proxy.record(upload, classify_request(upload), build_claim_payload(upload, classify_request(upload)))
    assert first.blocked is True
    prompt = TrafficRequest(
        method="POST", host="api.test", port=443, path="/v1/messages",
        headers={"Content-Type": "application/json"},
        body=b'{"messages": [{"role": "user", "content": "hello"}]}',
    )
    second = proxy.record(prompt, classify_request(prompt), build_claim_payload(prompt, classify_request(prompt)))
    assert second.blocked is False
    assert second.decision == "ALLOW"


def test_read_chunked_rejects_negative_size() -> None:
    import io

    from nomosguard.traffic.proxy import ProxyError, _read_chunked

    with pytest.raises(ProxyError, match="chunk size"):
        _read_chunked(io.BytesIO(b"-1\r\n"))


def test_read_exact_rejects_negative_length() -> None:
    import io

    from nomosguard.traffic.proxy import ProxyError, _read_exact

    with pytest.raises(ProxyError, match="negative"):
        _read_exact(io.BytesIO(b"abc"), -1)


def test_parse_http_request_rejects_truncated_headers() -> None:
    import io

    from nomosguard.traffic.proxy import ProxyError, _parse_http_request

    with pytest.raises(ProxyError, match="headers"):
        _parse_http_request(io.BytesIO(b"GET / HTTP/1.1\r\nHost: x"))


def test_split_authority_rejects_ipv6_junk_and_empty_port() -> None:
    from nomosguard.traffic.proxy import ProxyError, _split_authority

    with pytest.raises(ProxyError):
        _split_authority("[::1]junk")
    # An empty port after the colon defaults to 443 (pinned by
    # test_traffic_proxy.TestParsing.test_split_authority).
    assert _split_authority("[::1]:") == ("::1", 443)
    assert _split_authority("[::1]:8443") == ("::1", 8443)
    assert _split_authority("[::1]") == ("::1", 443)


def _engine_facts_for(claim: Claim) -> list:
    import nomosguard.facts_security  # noqa: F401  (registers the extractors)
    from nomosguard.ledger import EvidenceLedger as _Ledger
    from nomosguard.rules import RuleEngine

    ledger = _Ledger()
    ledger.append(claim)
    engine = RuleEngine()
    engine.add_facts_from_ledger(ledger)
    return list(engine.facts)


@pytest.mark.parametrize("port", [99999, -1])
def test_network_port_range_validated(port: int) -> None:
    from nomosguard.constants import CLAIM_KIND_NETWORK
    from nomosguard.rules import ClaimValueError

    claim = Claim(
        kind=CLAIM_KIND_NETWORK,
        payload={"host": "web01", "protocol": "tcp", "port": port, "allowed_from": ""},
        evidence="log line",
    )
    with pytest.raises(ClaimValueError, match="port"):
        _engine_facts_for(claim)


def test_severity_vocabulary_validated() -> None:
    from nomosguard.constants import CLAIM_KIND_VULN_SEVERITY
    from nomosguard.rules import ClaimValueError

    claim = Claim(
        kind=CLAIM_KIND_VULN_SEVERITY,
        payload={"host": "web01", "severity": "BOGUS"},
        evidence="log line",
    )
    with pytest.raises(ClaimValueError, match="severity"):
        _engine_facts_for(claim)


@pytest.mark.parametrize("cve", ["CVE-", "CVE-notanumber", "CVE-24-1234"])
def test_vuln_jsonl_rejects_malformed_cve_ids(cve: str) -> None:
    import json as _json

    from nomosguard.ingest.toolcall_jsonl import IngestError
    from nomosguard.ingest.vuln_jsonl import parse_vuln_line

    line = _json.dumps({"component": "x", "cve": cve, "severity": "high"})
    with pytest.raises(IngestError):
        parse_vuln_line(line, 1)


def test_cve_map_does_not_match_elasticbeanstalk_as_elasticsearch() -> None:
    from nomosguard.service_cve_map import cves_for_service

    assert "CVE-2015-1427" not in cves_for_service("ElasticBeanstalk")
    assert "CVE-2015-1427" in cves_for_service("Elasticsearch")
    assert "CVE-2015-1427" in cves_for_service("elastic")


def test_vuln_db_memory_cache_keys_normalized(tmp_path: Path) -> None:
    from nomosguard.vuln_db import CachedNVDClient

    payload = {"id": "CVE-2024-12345", "descriptions": []}
    db = CachedNVDClient(cache_dir=tmp_path, offline=True, cache={"cve-2024-12345": payload})
    assert db.get_cve("CVE-2024-12345") == payload


def test_vuln_db_disk_cache_rejects_mismatched_payload_id(tmp_path: Path) -> None:
    import json as _json

    from nomosguard.vuln_db import CachedNVDClient

    db = CachedNVDClient(cache_dir=tmp_path, offline=True, cache_ttl_s=None)
    path = db._cache_path("CVE-2024-12345")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_json.dumps({"cve": {"id": "CVE-9999-99999"}, "cached_at": 0}), encoding="utf-8")
    assert db.get_cve("CVE-2024-12345") is None


def test_explain_counts_base_and_derived_facts(tmp_path: Path) -> None:
    from nomosguard.constants import CLAIM_KIND_NETWORK
    from nomosguard.mcp_server import NomosGuardSession
    from nomosguard.rules import Pattern, Rule

    rule = Rule(
        name="r",
        body=(Pattern("?h", "netAccess", "?p"),),
        head=Pattern("?h", "derivedRel", "?p"),
    )
    ledger = EvidenceLedger()
    ledger.append(Claim(
        kind=CLAIM_KIND_NETWORK,
        payload={"host": "web01", "protocol": "tcp", "port": 443, "allowed_from": "adm"},
        evidence="log line",
    ))
    path = tmp_path / "ledger.jsonl"
    ledger.save(path)
    session = NomosGuardSession(rules=[rule], policy_rules=[], ledger_path=path)
    summary = session.explain()["summary"]
    assert "Base facts: 2" in summary
    assert "Derived facts: 1" in summary


def test_normalize_json_epoch_becomes_iso_bracket() -> None:
    import json as _json

    from nomosguard.log_normalize import normalize_line

    line = _json.dumps({"timestamp": 1700000000, "event": "auth", "src_ip": "203.0.113.77", "msg": "failed password"})
    normalized = normalize_line(line)
    assert normalized is not None
    assert normalized.render().startswith("[2023-11-14T22:13:20Z] ")


def test_temporal_bracket_epoch_and_invalid_time() -> None:
    from nomosguard.temporal import _to_seconds

    assert _to_seconds("[1700000000] x") == 1700000000
    assert _to_seconds("[99:99:99] x") is None


def test_normalized_epoch_failed_logins_across_midnight_fire_brute_force() -> None:
    import json as _json

    from nomosguard.log_normalize import normalize_logs
    from nomosguard.temporal import default_temporal_rules, evaluate_temporal

    base = 1700006396  # 2023-11-14T23:59:56Z; +2s steps cross midnight
    lines = [
        _json.dumps({"timestamp": base + i * 2, "src_ip": "203.0.113.77:1234", "msg": "failed password"})
        for i in range(6)
    ]
    result = evaluate_temporal(normalize_logs(lines), default_temporal_rules())
    assert ("203.0.113.77", "bruteForceDetected", "brute_force") in result.facts


def test_custom_temporal_rule_yields_engine_fact() -> None:
    from nomosguard.rules import RuleEngine
    from nomosguard.temporal import TemporalRule
    from nomosguard.temporal_bridge import run_temporal_into_ledger

    rule = TemporalRule(
        name="login_storm", group_by=r"src=(\S+?):", match=r"failed",
        threshold=2, window_s=60, fact_relation="loginStorm", fact_object="storm",
    )
    lines = [
        "[08:00:00] auth: src=1.1.1.1:1111 failed password",
        "[08:00:10] auth: src=1.1.1.1:1111 failed password",
    ]
    ledger, _result = run_temporal_into_ledger(lines, [rule])
    engine = RuleEngine()
    engine.add_facts_from_ledger(ledger)
    assert ("1.1.1.1", "loginStorm", "storm") in {(f.subject, f.relation, f.object) for f in engine.facts}


def test_custom_signature_yields_engine_facts() -> None:
    from nomosguard.rules import RuleEngine
    from nomosguard.signature_bridge import run_signatures_into_ledger
    from nomosguard.signatures import Signature

    sig = Signature(
        id="ACME-1", title="Custom ACME signature", level="critical",
        detection=(("failed", "ACME"),),
    )
    ledger, _matches = run_signatures_into_ledger(
        ["src=1.2.3.4:99 failed ACME probe"], [sig])
    engine = RuleEngine()
    engine.add_facts_from_ledger(ledger)
    triples = {(f.subject, f.relation, f.object) for f in engine.facts}
    assert ("1.2.3.4", "signatureMatched", "ACME-1") in triples
    assert ("1.2.3.4", "maliciousActivity", "Custom ACME signature") in triples


def test_field_scoped_signature_captures_field_value() -> None:
    from nomosguard.signatures import Signature, match_all

    sig = Signature(
        id="ACME-2", title="Field capture", level="medium",
        detection=(("field:eventid", "4625"),),
    )
    matches = match_all(["src=1.2.3.4 eventid=4625 failed password"], [sig])
    assert len(matches) == 1
    assert matches[0].captured == ("4625",)

