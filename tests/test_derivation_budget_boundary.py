"""DerivationBudgetError must stay inside the SDK boundary (fail-closed)."""

from __future__ import annotations

import pytest

from nomosguard import mcp_server
from nomosguard.rules import DerivationBudgetError, RuleEngine


def _boom(self) -> dict:  # noqa: ANN001 - monkeypatched bound method shape
    raise DerivationBudgetError("safety budget exceeded")


@pytest.fixture()
def session(monkeypatch: pytest.MonkeyPatch) -> mcp_server.NomosGuardSession:
    monkeypatch.setattr(RuleEngine, "derive", _boom)
    return mcp_server.NomosGuardSession()


def test_decide_denies_on_budget(session: mcp_server.NomosGuardSession) -> None:
    result = session.decide()
    assert result["denied"] is True
    assert "derivation budget exceeded" in result["reason"]


def test_derive_paths_denies_on_budget(session: mcp_server.NomosGuardSession) -> None:
    result = session.derive_paths()
    assert result["denied"] is True
    assert "derivation budget exceeded" in result["reason"]


def test_explain_denies_on_budget(session: mcp_server.NomosGuardSession) -> None:
    result = session.explain()
    assert result["denied"] is True
    assert "derivation budget exceeded" in result["reason"]
