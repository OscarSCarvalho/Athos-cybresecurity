"""Reteste: corrigido, continua, novo e não verificado."""
import json

import pytest

from scripts import retest as rt


def _f(fid, rule, tool="semgrep", line=10, severity="High", fp=None):
    return {"id": fid, "fingerprint": fp or f"fp-{fid}", "title": f"t-{rule}", "severity": severity,
            "category": "code_security", "tool": {"name": tool, "rule_id": rule}, "file": "app.py",
            "location": {"start_line": line, "end_line": line, "endpoint": None}, "status": "Open"}


def _ok(*tools, failed=()):
    return ([{"tool": t, "status": "success"} for t in tools]
            + [{"tool": t, "status": "failed"} for t in failed])


def _baseline(findings, tools):
    return {"audit_id": "20261224-100000-vapp", "created_at": "2026-12-24T10:00:00+00:00", "target": "/x/vapp",
            "findings": findings, "tool_results": tools}


def test_classifica_corrigido_continua_novo_e_nao_verificado():
    before = [_f("a", "sql"), _f("b", "eval", line=20), _f("c", "B404", tool="bandit", severity="Low"),
              _f("d", "shell", line=30)]
    now = [_f("d2", "shell", line=32),                 # continua (linha deslocada)
           _f("e", "xss", line=40),                    # novo
           _f("f", "CVE-1", tool="osv-scanner")]       # novo, ferramenta que não rodou antes
    result = rt.compare(_baseline(before, _ok("semgrep", "bandit")), now, _ok("semgrep", "osv-scanner", failed=["bandit"]))
    assert result["counts"] == {"fixed": 2, "still_open": 1, "new": 2, "not_verified": 1}
    assert {i["previous_id"] for i in result["fixed"]} == {"a", "b"}
    assert all(i["status"] == "Fixed" and i["id"] is None for i in result["fixed"])
    assert result["not_verified"][0]["previous_id"] == "c"     # o Bandit falhou: ausência não prova nada
    assert result["still_open"][0] == {**result["still_open"][0], "id": "d2", "previous_id": "d"}
    new = {i["id"]: i["tool_in_baseline"] for i in result["new"]}
    assert new == {"e": True, "f": False}
    assert result["baseline_id"] == "20261224-100000-vapp"


def test_tudo_igual():
    same = [_f("a", "sql"), _f("b", "eval", line=20)]
    result = rt.compare(_baseline(same, _ok("semgrep")), [dict(f) for f in same], _ok("semgrep"))
    assert result["counts"] == {"fixed": 0, "still_open": 2, "new": 0, "not_verified": 0}


def test_ordem_por_severidade():
    before = [_f("l", "r1", severity="Low"), _f("c", "r2", severity="Critical", line=20)]
    result = rt.compare(_baseline(before, _ok("semgrep")), [], _ok("semgrep"))
    assert [i["severity"] for i in result["fixed"]] == ["Critical", "Low"]


def test_load_baseline(tmp_path):
    aud = tmp_path / "20261224-100000-vapp"
    aud.mkdir()
    (aud / "findings.json").write_text(json.dumps(_baseline([], [])), encoding="utf-8")
    assert rt.load_baseline(aud, tmp_path / "vapp")["audit_id"] == "20261224-100000-vapp"     # pasta
    assert rt.load_baseline(aud / "findings.json", "C:/outro/lugar/vapp")["findings"] == []   # arquivo
    with pytest.raises(rt.RetestError, match="outro projeto"):
        rt.load_baseline(aud, tmp_path / "loja")
    with pytest.raises(rt.RetestError, match="não encontrada"):
        rt.load_baseline(tmp_path / "nada", tmp_path / "vapp")
    (aud / "findings.json").write_text("{", encoding="utf-8")
    with pytest.raises(rt.RetestError, match="inválido"):
        rt.load_baseline(aud, tmp_path / "vapp")
    (aud / "findings.json").write_text("[]", encoding="utf-8")
    with pytest.raises(rt.RetestError, match="não é um findings.json"):
        rt.load_baseline(aud, tmp_path / "vapp")
