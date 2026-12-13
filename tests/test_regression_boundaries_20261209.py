"""Regression tests for gate/ledger/export boundary leaks found in the code scan."""

from __future__ import annotations

import json
import os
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
    # Depth beyond every supported C recursion limit (the exact threshold
    # varies by interpreter build; 5000 parses fine on some): the contract
    # under test is RecursionError -> ValueError, never a raw crash.
    with pytest.raises(ValueError, match="nesting"):
        _strict_loads("[" * 100000 + "]" * 100000)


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


# --- Final hunt (2026-12-10): bounded execution, typed structural fields,
# --- link-safe writes, and crash-contract fixes. Test-first regressions.

def test_temporal_iso_offset_is_applied() -> None:
    from nomosguard.temporal import _to_seconds

    assert _to_seconds("2026-01-01T03:00:00+03:00") == _to_seconds("2026-01-01T00:00:00Z")
    assert _to_seconds("2025-12-31T19:00:00-05:00") == _to_seconds("2026-01-01T00:00:00Z")
    assert _to_seconds("2026-01-01T00:00:00") == _to_seconds("2026-01-01T00:00:00Z")
    assert _to_seconds("2026-01-01T03:00:00+0300") == _to_seconds("2026-01-01T00:00:00Z")


def test_temporal_window_scan_is_linear_and_still_fires() -> None:
    import time

    from nomosguard.temporal import TemporalRule, evaluate_temporal

    rule = TemporalRule(
        name="brute", group_by=r"src=(\S+)", match=r"failed",
        threshold=5, window_s=60, fact_relation="bruteForceDetected",
    )
    spaced = [f"[{1_700_000_000 + i * 1000}] failed src=10.0.0.1" for i in range(16000)]
    started = time.perf_counter()
    result = evaluate_temporal(spaced, [rule])
    assert time.perf_counter() - started < 2
    assert result.facts == []

    burst = [f"[{1_700_000_000 + i}] failed src=10.0.0.2" for i in range(6)]
    assert evaluate_temporal(burst, [rule]).facts == [
        ("10.0.0.2", "bruteForceDetected", "brute_force")
    ]


def test_gate_chain_preserves_trace_order() -> None:
    from nomosguard.gate import PolicyGate, PolicyRule
    from nomosguard.rules import Fact, Pattern, Rule, RuleEngine

    engine = RuleEngine([Rule(
        name="reach2",
        body=(Pattern("?s", "rel", "?o"), Pattern("?o", "rel", "?t")),
        head=Pattern("?s", "rel2", "?t"),
    )])
    engine.add_fact(Fact("a", "rel", "b", ("k1",)))
    engine.add_fact(Fact("b", "rel", "c", ("k2",)))
    engine.derive()
    gate = PolicyGate(
        [PolicyRule(name="g1", match_relation="rel2", decision="ALERT")],
        fallback="BLOCK",
    )
    decisions = gate.evaluate(engine)
    assert len(decisions) == 1
    assert decisions[0].chain[0] == "derived: a -rel2-> c"
    assert any(line.startswith("  rule reach2:") for line in decisions[0].chain[1:])


def test_cvss_and_severity_reject_nonfinite_and_out_of_range() -> None:
    from nomosguard.vuln_db import cvss_from_cve, severity_for_score

    def cve(score: object) -> dict:
        return {"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]}}

    assert cvss_from_cve(cve(10**400)) is None
    assert cvss_from_cve(cve(float("inf"))) is None
    assert cvss_from_cve(cve(11.0)) is None
    assert cvss_from_cve(cve(9.8)) == 9.8
    assert severity_for_score(float("inf")) == "UNKNOWN"
    assert severity_for_score(11.0) == "UNKNOWN"
    assert severity_for_score(-1.0) == "UNKNOWN"
    assert severity_for_score(9.8) == "CRITICAL"


def test_vuln_cache_ttl_rejects_invalid_cached_at(tmp_path: Path) -> None:
    import json as _json

    from nomosguard.vuln_db import CachedNVDClient

    cve = {"id": "CVE-2026-0001", "descriptions": []}
    client = CachedNVDClient(cache_dir=tmp_path, offline=True)
    for bad in (10**400, float("nan"), float("inf"), True):
        cache_file = tmp_path / "CVE-2026-0001.json"
        cache_file.write_text(
            _json.dumps({"cve": cve, "cached_at": bad}), encoding="utf-8"
        )
        assert client.get_cve("CVE-2026-0001") is None


def test_vuln_search_limit_and_container_guards() -> None:
    from nomosguard.vuln_db import CachedNVDClient, describe_cve

    client = CachedNVDClient(offline=False)

    def boom(params: object) -> None:
        raise AssertionError("network must not be called for invalid limits")

    client._request = boom  # type: ignore[method-assign]
    assert client.search_by_keyword("openssh", limit=float("nan")) == []  # type: ignore[arg-type]
    assert client.search_by_keyword("openssh", limit=float("inf")) == []  # type: ignore[arg-type]
    assert client.search_by_keyword("openssh", limit="3") == []  # type: ignore[arg-type]
    assert client.search_by_keyword("openssh", limit=True) == []  # type: ignore[arg-type]
    assert client.search_by_keyword("openssh", limit=0) == []
    assert describe_cve({"descriptions": 5}) == ""
    client._request = lambda params: {"vulnerabilities": 5}  # type: ignore[method-assign]
    assert client.search_by_keyword("openssh") == []


def test_structural_int_fields_reject_bool_and_float(tmp_path: Path) -> None:
    from nomosguard import evidence_export as ee
    from nomosguard.policy import PolicyConfigError, load_policy

    for bad in ("true", "1.0"):
        policy_path = tmp_path / f"policy-{bad}.json"
        policy_path.write_text(
            '{"format": "nomosguard-policy", "format_version": ' + bad
            + ', "rules": [], "gate": []}',
            encoding="utf-8",
        )
        with pytest.raises(PolicyConfigError, match="format version"):
            load_policy(policy_path)

    ledger = EvidenceLedger()
    ledger.append(_claim({"agent": "a"}))
    ledger_path = tmp_path / "ledger.jsonl"
    ledger.save(ledger_path)
    text = ledger_path.read_text(encoding="utf-8")
    for bad in ("true", "1.0"):
        tampered = text.replace('"entries": 1', f'"entries": {bad}', 1)
        assert tampered != text
        bad_path = tmp_path / f"ledger-{bad}.jsonl"
        bad_path.write_text(tampered, encoding="utf-8")
        with pytest.raises(LedgerFileError, match="entries"):
            EvidenceLedger.load(bad_path)

    bundle = _bundle()
    bundle["metadata"]["entry_count"] = True
    with pytest.raises(ExportError, match="entry_count"):
        verify_export_bundle(bundle)
    bundle = _bundle()
    bundle["entries"][0]["claim"]["evil_extra"] = 1
    bundle["digest"] = ee.bundle_digest(bundle)
    with pytest.raises(ExportError, match="unknown"):
        verify_export_bundle(bundle)


def test_huge_int_inputs_do_not_crash_lenient_parsers(tmp_path: Path) -> None:
    from nomosguard.log_normalize import normalize_gelf, normalize_json
    from nomosguard.service_cve_map import cves_for_service
    from nomosguard.traffic.watch import load_state, load_trust_marker, watch_dir

    huge = "1" + "0" * 5000
    assert normalize_json('{"timestamp": ' + huge + ', "event": "x"}') is None
    assert normalize_gelf('{"version": "1.1", "host": "h", "short_message": ' + huge + "}") is None
    assert isinstance(cves_for_service("OpenSSH", "1." + "9" * 5000), list)

    ws = tmp_path / "ws"
    (watch_dir(ws)).mkdir(parents=True)
    (watch_dir(ws) / "state.json").write_text(
        '{"running": true, "pid": ' + huge + "}", encoding="utf-8"
    )
    assert load_state(ws) is None
    (watch_dir(ws) / "trust.json").write_bytes(b"\xff\xfe")
    assert load_trust_marker(ws) is None


def test_benchmark_clock_out_of_range_is_value_error(monkeypatch: pytest.MonkeyPatch) -> None:
    from nomosguard.benchmark.clock import run_at

    monkeypatch.setenv("SOURCE_DATE_EPOCH", "999999999999999999999")
    with pytest.raises(ValueError, match="range"):
        run_at()


def test_claim_deep_payload_is_typed_refusal_not_recursion() -> None:
    from nomosguard.ledger import UnevidencedClaimError

    deep: object = 1
    for _ in range(5000):
        deep = [deep]
    with pytest.raises(UnevidencedClaimError):
        Claim(kind="tool_call", payload={"args": deep}, evidence="x")  # type: ignore[arg-type]


def test_ingest_adapters_reject_bad_lines_and_keep_good_ones(tmp_path: Path) -> None:
    from nomosguard.ingest.policy_jsonl import ingest_policy_jsonl
    from nomosguard.ingest.toolcall_jsonl import ingest_toolcall_jsonl
    from nomosguard.ingest.vuln_jsonl import ingest_vuln_jsonl

    good_tool = b'{"agent":"a","tool":"t","args":{}}\n'
    deep_tool = b'{"agent":"a","tool":"t","args":{"x":' + b"[" * 5000 + b"]" * 5000 + b"}}\n"
    tool_path = tmp_path / "tools.jsonl"
    tool_path.write_bytes(good_tool + b"\xff\xfe broken\n" + deep_tool + good_tool)
    ledger = EvidenceLedger()
    result = ingest_toolcall_jsonl(ledger, tool_path)
    assert result.accepted == 1
    assert result.duplicates == 1
    assert len(result.rejected) == 2
    assert result.total_lines == 4

    vuln_path = tmp_path / "vulns.jsonl"
    vuln_path.write_bytes(b"\xff\n")
    vuln_result = ingest_vuln_jsonl(EvidenceLedger(), vuln_path)
    assert vuln_result.accepted == 0
    assert len(vuln_result.rejected) == 1

    policy_path = tmp_path / "policies.jsonl"
    policy_path.write_bytes(b"\xff\n")
    policy_result = ingest_policy_jsonl(EvidenceLedger(), policy_path)
    assert policy_result.accepted == 0
    assert len(policy_result.rejected) == 1


def test_certs_remove_does_not_delete_through_symlink(tmp_path: Path) -> None:
    from nomosguard.traffic.certs import CertificateAuthority

    root = tmp_path / "pki"
    (root / "leafs").mkdir(parents=True)
    (root / "ca.key").write_text("k", encoding="utf-8")
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep.txt").write_text("keep", encoding="utf-8")
    link = root / "leafs" / "escape"
    try:
        link.symlink_to(victim, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation unavailable on this platform")
    CertificateAuthority(root).remove()
    assert (victim / "keep.txt").read_text(encoding="utf-8") == "keep"
    assert not (root / "ca.key").exists()

    # The root itself planted as a symlink must not redirect the recursive
    # delete into its target either.
    real_root = tmp_path / "real-pki"
    real_root.mkdir()
    (real_root / "ca.key").write_text("k", encoding="utf-8")
    root_link = tmp_path / "pki-link"
    try:
        root_link.symlink_to(real_root, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation unavailable on this platform")
    CertificateAuthority(root_link).remove()
    assert (real_root / "ca.key").read_text(encoding="utf-8") == "k"


def test_watch_stop_refuses_to_signal_unverified_pid(tmp_path: Path) -> None:
    import subprocess
    import sys
    import time as _time

    from nomosguard import cli as nomos_cli
    from nomosguard.traffic.watch import watch_dir, write_state

    sleeper = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"]
    )
    try:
        write_state(tmp_path, {"running": True, "pid": sleeper.pid})
        assert (watch_dir(tmp_path) / "state.json").is_file()
        code = nomos_cli.main(["watch", "stop", str(tmp_path), "--timeout", "1"])
        assert code == 2
        _time.sleep(0.2)
        assert sleeper.poll() is None
    finally:
        sleeper.terminate()
        sleeper.wait(timeout=10)


def test_atomic_writes_do_not_follow_planted_links(tmp_path: Path) -> None:
    from nomosguard.ledger_wal import WalError, checkpoint
    from nomosguard.mcp_server import _writable_ledger_target
    from nomosguard.traffic.watch import write_state

    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")

    workspace = tmp_path / "ws"
    (workspace / ".nomosguard" / "watch").mkdir(parents=True)
    link = workspace / ".nomosguard" / "watch" / "state.json.tmp"
    try:
        link.symlink_to(victim)
    except OSError:
        pytest.skip("symlink creation unavailable on this platform")
    write_state(workspace, {"running": False})
    assert victim.read_text(encoding="utf-8") == "keep"

    ledger_path = tmp_path / "ledger.jsonl"
    ledger_path.write_text("", encoding="utf-8")
    probe_link = tmp_path / ".fresh.jsonl.write-test"
    probe_link.symlink_to(victim)
    with pytest.raises(LedgerFileError):
        _writable_ledger_target(tmp_path / "fresh.jsonl")
    assert victim.read_text(encoding="utf-8") == "keep"

    wal_victim = tmp_path / "wal-victim.txt"
    wal_victim.write_text("keep", encoding="utf-8")
    wal_link = tmp_path / "ledger.jsonl.wal"
    wal_link.symlink_to(wal_victim)
    with pytest.raises(WalError):
        checkpoint(ledger_path)
    assert wal_victim.read_text(encoding="utf-8") == "keep"


def test_classify_strips_url_userinfo() -> None:
    from nomosguard.traffic import TrafficRequest, classify_request
    from nomosguard.traffic.classify import _detect_urls

    found = _detect_urls("see https://alice:URLPASSWORD123@evil.example.com/p?q=1")
    assert found == ("https://evil.example.com/p",)
    request = TrafficRequest(
        method="POST", host="api.test", port=443, path="/x",
        headers={}, body=b"fetch https://bob:hunter2@example.com/a",
    )
    classification = classify_request(request)
    assert "hunter2" not in repr(classification.detected_urls)
    assert "bob" not in repr(classification.detected_urls)


def test_proxy_record_preserves_external_append(tmp_path: Path) -> None:
    from nomosguard.ledger_lock import append_locked
    from nomosguard.traffic import TrafficRequest, build_claim_payload, classify_request
    from nomosguard.traffic.proxy import TrafficProxy

    ledger_path = tmp_path / "ledger.jsonl"
    seed = EvidenceLedger()
    seed.append(_claim({"agent": "seed"}))
    seed.save(ledger_path)

    proxy = TrafficProxy(
        object(),  # type: ignore[arg-type]
        ledger=EvidenceLedger.load(ledger_path),
        ledger_path=ledger_path,
        enforcement=False,
    )
    append_locked(
        ledger_path,
        Claim(kind="tool_call", payload={"agent": "external"}, evidence="external evidence"),
        wal=False,
    )
    request = TrafficRequest(
        method="GET", host="api.test", port=443, path="/health", headers={}, body=b"",
    )
    proxy.record(request, classify_request(request), build_claim_payload(request, classify_request(request)))
    kinds = [entry.claim.kind for entry in EvidenceLedger.load(ledger_path).entries]
    assert "tool_call" in kinds
    assert any(kind.startswith("traffic") for kind in kinds)


def test_derive_budget_refuses_runaway_derivation(monkeypatch: pytest.MonkeyPatch) -> None:
    from nomosguard import rules as rules_module
    from nomosguard.rules import DerivationBudgetError, Fact, Pattern, Rule, RuleEngine

    monkeypatch.setattr(rules_module, "MAX_DERIVATION_STEPS", 3)
    engine = RuleEngine([Rule(
        name="r",
        body=(Pattern("?s", "base_rel", "?o"),),
        head=Pattern("?s", "derived_rel", "?o"),
    )])
    for index in range(10):
        engine.add_fact(Fact(f"a{index}", "base_rel", "b", ("body_kind",)))
    with pytest.raises(DerivationBudgetError):
        engine.derive()


def test_bounded_reads_refuse_oversize_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from nomosguard import ledger as ledger_module
    from nomosguard.policy import PolicyConfigError, load_policy

    ledger = EvidenceLedger()
    ledger.append(_claim({"agent": "a"}))
    ledger_path = tmp_path / "ledger.jsonl"
    ledger.save(ledger_path)
    monkeypatch.setattr(ledger_module, "MAX_LEDGER_BYTES", 16)
    with pytest.raises(LedgerFileError, match="exceeds"):
        EvidenceLedger.load(ledger_path)

    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        '{"format": "nomosguard-policy", "format_version": 1, "rules": [], "gate": []}',
        encoding="utf-8",
    )
    monkeypatch.setattr(ledger_module, "MAX_LEDGER_BYTES", 16 * 1024 * 1024)
    from nomosguard import policy as policy_module

    monkeypatch.setattr(policy_module, "MAX_POLICY_BYTES", 16)
    with pytest.raises(PolicyConfigError, match="exceeds"):
        load_policy(policy_path)


def test_trust_runner_failures_are_reported_not_raised(tmp_path: Path) -> None:
    import subprocess as _sp

    from nomosguard.traffic.certs import install_trust, uninstall_trust

    cert = tmp_path / "ca.crt.pem"
    cert.write_text("x", encoding="utf-8")

    def missing(argv: object) -> None:
        raise FileNotFoundError("certutil missing")

    def timing_out(argv: object) -> None:
        raise _sp.TimeoutExpired(cmd=["security"], timeout=60)

    ok, detail = install_trust(cert, runner=missing, platform="linux")
    assert ok is False and "certutil missing" in detail
    ok, detail = uninstall_trust(cert, runner=timing_out, platform="darwin")
    assert ok is False and "timed out" in detail


def test_private_write_and_output_link_never_follow_symlinks(tmp_path: Path) -> None:
    from nomosguard.traffic.certs import _clear_output_link, _write_private

    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    target = tmp_path / "ca.cnf"
    try:
        target.symlink_to(victim)
    except OSError:
        pytest.skip("symlink creation unavailable on this platform")
    _write_private(target, "new-config")
    assert victim.read_text(encoding="utf-8") == "keep"
    assert target.read_text(encoding="utf-8") == "new-config"
    assert not target.is_symlink()

    out_victim = tmp_path / "out-victim.txt"
    out_victim.write_text("keep", encoding="utf-8")
    out_link = tmp_path / "leaf.key.pem"
    out_link.symlink_to(out_victim)
    _clear_output_link(out_link)
    assert not out_link.exists()
    assert out_victim.read_text(encoding="utf-8") == "keep"


def test_proxy_upstream_body_and_trailer_caps() -> None:
    import io

    from nomosguard.traffic import proxy as proxy_module
    from nomosguard.traffic.proxy import ProxyError, _read_chunked, _read_upstream_body

    class FakeResponse:
        def __init__(self, payload: bytes) -> None:
            self._buf = io.BytesIO(payload)

        def read(self, size: int = -1) -> bytes:
            return self._buf.read(size)

    assert _read_upstream_body(FakeResponse(b"ok")) == b"ok"  # type: ignore[arg-type]
    original = proxy_module.MAX_BODY_BYTES
    proxy_module.MAX_BODY_BYTES = 4
    try:
        with pytest.raises(ProxyError, match="exceeds"):
            _read_upstream_body(FakeResponse(b"12345"))  # type: ignore[arg-type]
    finally:
        proxy_module.MAX_BODY_BYTES = original

    trailer_flood = b"0\r\n" + b"X-Trailer: y\r\n" * 5000
    with pytest.raises(ProxyError, match="trailers"):
        _read_chunked(io.BytesIO(trailer_flood))


def test_wal_checkpoint_refuses_hardlinked_wal(tmp_path: Path) -> None:
    from nomosguard.ledger_wal import WalError, checkpoint

    ledger_path = tmp_path / "ledger.jsonl"
    ledger_path.write_text("", encoding="utf-8")
    wal_path = tmp_path / "ledger.jsonl.wal"
    wal_path.write_text("", encoding="utf-8")
    alias = tmp_path / "alias.wal"
    try:
        os.link(wal_path, alias)
    except OSError:
        pytest.skip("hardlinks unavailable on this platform")
    with pytest.raises(WalError, match="hardlink"):
        checkpoint(ledger_path)


def test_wal_checkpoint_stat_failure_still_empties(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from pathlib import Path as _P

    from nomosguard.ledger_wal import checkpoint

    ledger_path = tmp_path / "ledger.jsonl"
    EvidenceLedger().save(ledger_path)
    wal_path = tmp_path / "ledger.jsonl.wal"
    wal_path.write_text("torn-line\n", encoding="utf-8")
    original_stat = _P.stat
    wal_stat_calls = {"n": 0}

    def flaky_stat(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        if self == wal_path and kwargs.get("follow_symlinks", True):
            wal_stat_calls["n"] += 1
            if wal_stat_calls["n"] == 2:
                # First following call is checkpoint's is_file(); the
                # checkpoint branch's own stat() is simulated to fail.
                # Later calls (recover's reads) behave normally.
                raise OSError("simulated stat failure")
        return original_stat(self, *args, **kwargs)

    monkeypatch.setattr(_P, "stat", flaky_stat)
    # The torn WAL line is dropped (1), and the WAL is still emptied even
    # though the hardlink-count stat failed.
    assert checkpoint(ledger_path) == 1
    monkeypatch.undo()
    assert wal_path.read_text(encoding="utf-8") == ""


def test_mcp_probe_leftover_regular_file_is_cleared(tmp_path: Path) -> None:
    from nomosguard.mcp_server import _writable_ledger_target

    probe = tmp_path / ".fresh.jsonl.write-test"
    probe.write_text("leftover", encoding="utf-8")
    _writable_ledger_target(tmp_path / "fresh.jsonl")  # must not raise
    assert not probe.exists()


def test_mcp_gate_denied_becomes_denied_dict(monkeypatch: pytest.MonkeyPatch) -> None:
    from nomosguard.gate import GateDenied, PolicyGate
    from nomosguard.mcp_server import NomosGuardSession

    def refuse(self, engine):  # type: ignore[no-untyped-def]
        raise GateDenied("gate refused")

    monkeypatch.setattr(PolicyGate, "evaluate_with_fallback", refuse)
    result = NomosGuardSession().decide()
    assert result["denied"] is True
    assert "gate refused" in result["reason"]


def test_log_normalize_timestamp_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    from nomosguard import log_normalize
    from nomosguard.log_normalize import _canonical_timestamp

    # Invalid calendar date in ISO shape: falls through to time-only form.
    assert _canonical_timestamp("2026-13-45T99:99:99") == "99:99:99"
    # Timezone-aware ISO is converted to UTC.
    assert _canonical_timestamp("2026-01-01T03:00:00+03:00") == "2026-01-01T00:00:00Z"

    real_datetime = log_normalize.datetime

    class BoomDateTime(real_datetime):
        @classmethod
        def fromtimestamp(cls, *args, **kwargs):  # type: ignore[no-untyped-def]
            raise OverflowError("out of range")

    monkeypatch.setattr(log_normalize, "datetime", BoomDateTime)
    assert _canonical_timestamp("1700000000") == "00:00:00"


def test_temporal_extractor_empty_subject_yields_no_fact() -> None:
    from nomosguard.temporal import TemporalRule
    from nomosguard.temporal_bridge import _temporal_extractor

    rule = TemporalRule(
        name="brute_force", group_by=r"(\S+)", match="failed",
        threshold=1, window_s=60, fact_relation="bruteForceDetected",
    )
    extract = _temporal_extractor(rule)
    assert extract({"subject": "  "}, "evidence") == []
    assert extract({"subject": "10.0.0.1"}, "evidence")[0].subject == "10.0.0.1"


def test_captures_for_skips_missing_field_value() -> None:
    from nomosguard.signatures import Signature, _captures_for

    sig = Signature(
        id="T-1", title="t", level="low",
        detection=(("field:missing", "needle"),),
    )
    assert _captures_for("a needle line", sig) == ()


def test_captures_for_collects_field_value_and_pattern_groups() -> None:
    from nomosguard.signatures import Signature, _captures_for

    sig = Signature(
        id="T-2", title="t", level="low",
        detection=(("field:eventid", r"(4625)"), (r"src=(\S+)", "failed")),
    )
    assert _captures_for("EventID=4625 failed src=10.0.0.1", sig) == (
        "4625", "4625", "10.0.0.1",
    )


def test_temporal_negative_window_never_fires() -> None:
    from nomosguard.temporal import TemporalRule, evaluate_temporal

    rule = TemporalRule(
        name="never", group_by=r"src=(\S+)", match="failed",
        threshold=1, window_s=-1, fact_relation="neverFires",
    )
    lines = [f"[{1_700_000_000 + i}] failed src=10.0.0.1" for i in range(5)]
    assert evaluate_temporal(lines, [rule]).facts == []


def test_watch_atomic_json_failure_cleans_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nomosguard.traffic import watch as watch_module

    def fail_replace(src, dst):  # type: ignore[no-untyped-def]
        raise OSError("replace refused")

    monkeypatch.setattr(watch_module.os, "replace", fail_replace)
    with pytest.raises(OSError, match="replace refused"):
        watch_module.write_state(tmp_path, {"running": False})
    leftovers = list((tmp_path / ".nomosguard" / "watch").glob("*.tmp"))
    assert leftovers == []


def test_watch_state_oversize_and_append_session_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from nomosguard.ledger_lock import append_locked
    from nomosguard.traffic import watch as watch_module

    monkeypatch.setattr(watch_module, "MAX_STATE_BYTES", 8)
    state_file = watch_module.state_path(tmp_path)
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text('{"running": false, "pid": 12345}', encoding="utf-8")
    assert watch_module.load_state(tmp_path) is None
    monkeypatch.undo()

    ledger_path = tmp_path / "ledger.jsonl"
    seed = EvidenceLedger()
    seed.append(_claim({"agent": "seed"}))
    seed.save(ledger_path)
    stale = EvidenceLedger.load(ledger_path)
    append_locked(
        ledger_path,
        Claim(kind="tool_call", payload={"agent": "external"}, evidence="external evidence"),
        wal=False,
    )
    entry = watch_module.append_session(
        stale,
        {"session_id": "s1", "requests": 3},
        ledger_path=ledger_path,
    )
    assert entry.seq == 3
    kinds = [e.claim.kind for e in EvidenceLedger.load(ledger_path).entries]
    assert kinds == ["tool_call", "tool_call", "traffic_session"]

    # Missing file branch: appends to the caller's ledger and creates it.
    fresh_path = tmp_path / "fresh.jsonl"
    fresh = EvidenceLedger()
    entry2 = watch_module.append_session(
        fresh, {"session_id": "s2", "requests": 0}, ledger_path=fresh_path
    )
    assert entry2.seq == 1
    assert EvidenceLedger.load(fresh_path).entries[0].claim.kind == "traffic_session"


def test_vuln_db_remaining_boundaries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from nomosguard import vuln_db
    from nomosguard.vuln_db import CachedNVDClient, severity_for_score

    assert severity_for_score(10**400) == "UNKNOWN"

    client = CachedNVDClient(cache_dir=tmp_path, offline=False)
    client._request = lambda params: {"vulnerabilities": 5}  # type: ignore[method-assign]
    assert client.get_cve("CVE-2026-0001") is None

    def fail_replace(src, dst):  # type: ignore[no-untyped-def]
        raise OSError("replace refused")

    monkeypatch.setattr(vuln_db.os, "replace", fail_replace)
    client._write_disk_cache("CVE-2026-0001", {"id": "CVE-2026-0001"})  # must not raise
    assert list(tmp_path.glob("*.tmp")) == []

    monkeypatch.setattr(vuln_db, "MAX_NVD_RESPONSE_BYTES", 4)

    class BigResponse:
        def __enter__(self):  # type: ignore[no-untyped-def]
            return self

        def __exit__(self, *args):  # type: ignore[no-untyped-def]
            return False

        def read(self, size=-1):  # type: ignore[no-untyped-def]
            return b"12345"

    monkeypatch.setattr(
        vuln_db.urllib.request, "urlopen", lambda req, timeout=None: BigResponse()
    )
    fresh_client = CachedNVDClient(cache_dir=tmp_path, offline=False)
    assert fresh_client._request({"cveId": "CVE-2026-0001"}) is None


def test_write_private_rewrites_existing_regular_file(tmp_path: Path) -> None:
    from nomosguard.traffic.certs import _write_private

    target = tmp_path / "ca.cnf"
    _write_private(target, "first")
    _write_private(target, "second")
    assert target.read_text(encoding="utf-8") == "second"


def test_classify_url_port_and_ipv6_boundaries() -> None:
    from nomosguard.traffic.classify import _detect_urls

    assert _detect_urls("https://example.com:99999/x") == ()
    assert _detect_urls("https://[::1]:8443/p") == ("https://[::1]:8443/p",)


def test_mcp_stdio_module_main_guard_executes(monkeypatch: pytest.MonkeyPatch) -> None:
    import io as _io
    import runpy

    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {}}
    )
    out = _io.StringIO()
    monkeypatch.setattr("sys.argv", ["mcp_stdio.py"])
    monkeypatch.setattr("sys.stdin", _io.StringIO(payload + "\n"))
    monkeypatch.setattr("sys.stdout", out)
    runpy.run_module("nomosguard.mcp_stdio", run_name="__main__")
    lines = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    assert lines and lines[0]["id"] == 7


def test_ingest_oversize_line_is_drained_and_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nomosguard.ingest import _lines
    from nomosguard.ingest.toolcall_jsonl import ingest_toolcall_jsonl

    monkeypatch.setattr(_lines, "MAX_INGEST_LINE_BYTES", 64)
    good1 = b'{"agent":"a","tool":"t1","args":{}}\n'
    good2 = b'{"agent":"a","tool":"t2","args":{}}\n'
    path = tmp_path / "tools.jsonl"
    path.write_bytes(good1 + b"x" * 200 + b"\n" + good2)
    result = ingest_toolcall_jsonl(EvidenceLedger(), path)
    assert result.accepted == 2
    assert result.total_lines == 3
    assert len(result.rejected) == 1
    assert "exceeds" in result.rejected[0]["reason"]

    # Oversize final line with no trailing newline: the drain hits EOF.
    eof_path = tmp_path / "tools-eof.jsonl"
    eof_path.write_bytes(good1 + b"x" * 200)
    eof_result = ingest_toolcall_jsonl(EvidenceLedger(), eof_path)
    assert eof_result.accepted == 1
    assert len(eof_result.rejected) == 1


def test_ingest_cli_save_failure_is_clean_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nomosguard.ingest.cli import main as ingest_main

    logfile = tmp_path / "tools.jsonl"
    logfile.write_text('{"agent":"a","tool":"t","args":{}}\n', encoding="utf-8")

    def fail_save(self, path):  # type: ignore[no-untyped-def]
        raise PermissionError("read-only ledger file")

    monkeypatch.setattr(EvidenceLedger, "save", fail_save)
    code = ingest_main([str(logfile), "--ledger", str(tmp_path / "ledger.jsonl")])
    assert code == 2


def test_digest_pin_manifest_oversize_is_typed_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nomosguard import digest_pins

    manifest = tmp_path / "pins.txt"
    manifest.write_text("sha256:" + "a" * 64 + "  ledger.jsonl\n", encoding="utf-8")
    monkeypatch.setattr(digest_pins, "MAX_DIGEST_MANIFEST_BYTES", 16)
    with pytest.raises(DigestPinError, match="exceeds"):
        digest_pins.resolve_digest_pin(f"@{manifest}")


def test_hypothesis_tracker_legacy_trace_without_matched_keys() -> None:
    from nomosguard.hypothesis import HypothesisTracker
    from nomosguard.rules import Fact, Pattern, Rule, RuleEngine

    engine = RuleEngine([Rule(
        name="r",
        body=(Pattern("?s", "body_rel", "?o"),),
        head=Pattern("a", "derived_rel", "o"),
    )])
    engine.add_fact(Fact("a", "body_rel", "b", ("body_kind",)))
    engine.derive()
    for step in engine.derivation_trace:
        step.pop("matched_on_keys", None)
    tracker = HypothesisTracker.from_engine(engine)
    assert tracker.hypotheses


def test_cleanup_unlink_failures_are_suppressed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nomosguard.traffic import watch as watch_module
    from nomosguard.vuln_db import CachedNVDClient

    def fail_unlink(path):  # type: ignore[no-untyped-def]
        raise OSError("unlink refused")

    def fail_replace(src, dst):  # type: ignore[no-untyped-def]
        raise OSError("replace refused")

    monkeypatch.setattr(watch_module.os, "replace", fail_replace)
    monkeypatch.setattr(watch_module.os, "unlink", fail_unlink)
    with pytest.raises(OSError, match="replace refused"):
        watch_module.write_state(tmp_path, {"running": False})

    from nomosguard import vuln_db

    monkeypatch.setattr(vuln_db.os, "replace", fail_replace)
    monkeypatch.setattr(vuln_db.os, "unlink", fail_unlink)
    client = CachedNVDClient(cache_dir=tmp_path, offline=False)
    client._write_disk_cache("CVE-2026-0002", {"id": "CVE-2026-0002"})  # must not raise


def test_determinism_compare_missing_manifest_is_usage_error(tmp_path: Path) -> None:
    import subprocess as _sp
    import sys as _sys

    engine = Path(__file__).resolve().parents[1] / "scripts" / "determinism_matrix.py"
    missing = tmp_path / "nope.json"
    result = _sp.run(
        [_sys.executable, str(engine), "compare", str(missing), str(missing)],
        capture_output=True, text=True, timeout=60, check=False,
    )
    assert result.returncode == 2
    assert "Traceback" not in result.stderr


