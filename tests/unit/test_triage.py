"""Triagem: decisões humanas (falso positivo, confirmado, risco aceito) aplicadas aos achados."""
import json
from datetime import date

import pytest
import yaml

from conftest import load_raw
from scripts import triage as tr
from scripts.correlate import correlate
from scripts.normalize_results import normalize, sort_findings

SECRET = "Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG"
TODAY = date(2026, 12, 24)


def _findings(target):
    return sort_findings(normalize("semgrep", load_raw("semgrep_report.json", target), target)
                         + normalize("bandit", load_raw("bandit_report.json", target), target)
                         + normalize("gitleaks", load_raw("gitleaks_report.json", target), target))


def _entry(f, status="false_positive", **extra):
    return {"finding": f["id"], "fingerprint": f["fingerprint"], "tool": f["tool"]["name"],
            "rule_id": f["tool"]["rule_id"], "file": f.get("file"), "status": status,
            "reason": "motivo", "decided_by": "Oscar", "decided_at": "2026-12-24", **extra}


def _write(path, entries):
    path.write_text(yaml.safe_dump({"project": "vapp", "decisions": entries}, allow_unicode=True), encoding="utf-8")
    return path


def _by_rule(findings, rule):
    return next(f for f in findings if f["tool"]["rule_id"] == rule)


# --------------------------------------------------------------------------- #
def test_arquivo_ausente_nao_tem_decisoes(tmp_path):
    assert tr.load(tmp_path / "nao-existe.yaml") == []


@pytest.mark.parametrize("entry,msg", [
    ({"status": "ignorar", "reason": "x", "decided_by": "O", "fingerprint": "f"}, "status"),
    ({"status": "false_positive", "reason": "", "decided_by": "O", "fingerprint": "f"}, "reason"),
    ({"status": "false_positive", "reason": "x", "decided_by": " ", "fingerprint": "f"}, "decided_by"),
    ({"status": "false_positive", "reason": "x", "decided_by": "O"}, "fingerprint"),
    ({"status": "accepted_risk", "reason": "x", "decided_by": "O", "fingerprint": "f", "expires_at": "31/03"}, "data"),
])
def test_validacao_do_arquivo(tmp_path, entry, msg):
    with pytest.raises(tr.TriageError, match=msg):
        tr.load(_write(tmp_path / "t.yaml", [entry]))


def test_yaml_invalido(tmp_path):
    (tmp_path / "t.yaml").write_text("decisions: [unclosed", encoding="utf-8")
    with pytest.raises(tr.TriageError, match="inválido"):
        tr.load(tmp_path / "t.yaml")


def test_decisoes_e_propagacao_para_o_grupo(vulnerable_app):
    findings = _findings(vulnerable_app)
    groups = correlate(findings)
    shell_sg = _by_rule(findings, "athos-test.python.subprocess-shell-true")
    b404 = _by_rule(findings, "B404")
    gitleaks = next(f for f in findings if f["tool"]["name"] == "gitleaks")
    entries = [_entry(b404), _entry(shell_sg, "confirmed"), _entry(gitleaks, "accepted_risk", expires_at="2027-03-31")]
    summary = tr.apply(findings, groups, tr.load(_write(vulnerable_app / "t.yaml", entries)), TODAY)
    assert summary["applied"] == 3 and summary["unmatched"] == 0
    assert b404["status"] == "False Positive" and b404["verification"] == "detected"
    assert shell_sg["status"] == "Confirmed" and shell_sg["verification"] == "confirmed"
    assert gitleaks["status"] == "Accepted Risk"
    bandit_shell = _by_rule(findings, "B602")                       # mesmo grupo (linha 16)
    assert bandit_shell["status"] == "Confirmed"
    assert bandit_shell["triage"]["inherited_from"] == shell_sg["id"]
    assert not tr.is_active(b404) and not tr.is_active(gitleaks) and tr.is_active(shell_sg)
    assert summary["confirmed"] == 2


def test_decisao_vencida_e_ignorada(vulnerable_app):
    findings = _findings(vulnerable_app)
    b404 = _by_rule(findings, "B404")
    entries = tr.load(_write(vulnerable_app / "t.yaml", [_entry(b404, "accepted_risk", expires_at="2026-12-01")]))
    summary = tr.apply(findings, correlate(findings), entries, TODAY)
    assert b404["status"] == "Open" and "triage" not in b404
    assert summary["expired"][0]["finding"] == b404["id"] and summary["applied"] == 0


def test_linha_deslocada_ainda_casa(vulnerable_app):
    findings = _findings(vulnerable_app)
    b404 = _by_rule(findings, "B404")
    entry = {**_entry(b404), "fingerprint": "fingerprint-antigo"}  # a linha mudou depois da decisão
    tr.apply(findings, correlate(findings), [entry], TODAY)
    assert b404["status"] == "False Positive"


def test_na_duvida_a_decisao_nao_se_aplica(vulnerable_app):
    """Mesma regra duas vezes no arquivo e fingerprint diferente: não esconde o achado errado."""
    findings = _findings(vulnerable_app)
    b404 = _by_rule(findings, "B404")
    twin = {**b404, "id": "ATH-BD-gemeo", "fingerprint": "outro", "location": {**b404["location"], "start_line": 40}}
    findings.append(twin)
    summary = tr.apply(findings, correlate(findings), [{**_entry(b404), "fingerprint": "antigo"}], TODAY)
    assert summary["applied"] == 0 and summary["unmatched"] == 1
    assert b404["status"] == twin["status"] == "Open"


def test_add_registra_substitui_e_mascara(vulnerable_app, tmp_path):
    findings = _findings(vulnerable_app)
    audit = {"target": str(vulnerable_app), "findings": findings}
    path = tmp_path / "triage" / "vapp.yaml"
    b404 = _by_rule(findings, "B404")
    tr.add_decision(audit, b404["id"], "false_positive", "primeiro", "Oscar", path, today=TODAY)
    tr.add_decision(audit, b404["id"], "confirmed", f"token={SECRET}", "Oscar", path, today=TODAY)
    entries = tr.load(path)
    assert len(entries) == 1 and entries[0]["status"] == "confirmed"
    assert SECRET not in path.read_text(encoding="utf-8")
    assert path.read_text(encoding="utf-8").startswith("# Triagem do projeto")
    with pytest.raises(tr.TriageError, match="obrigatórios"):
        tr.add_decision(audit, b404["id"], "false_positive", "  ", "Oscar", path)
    with pytest.raises(tr.TriageError, match="não está"):
        tr.add_decision(audit, "ATH-XX-0000", "false_positive", "x", "Oscar", path)


def test_cli_add_list_apply(vulnerable_app, tmp_path, capsys):
    from scripts.normalize_results import summarize

    findings = _findings(vulnerable_app)
    audit = {"audit_id": "a1", "engine_version": "0.8.0", "target": str(vulnerable_app),
             "created_at": "2026-12-24T00:00:00+00:00",
             "authorization": {"approved_by": "Oscar", "approved_at": "2026-12-24", "operations": ["sast"]},
             "stack": {}, "tool_results": [], "findings": findings, "summary": summarize(findings),
             "limitations": []}
    out = tmp_path / "aud"
    out.mkdir()
    fj = out / "findings.json"
    fj.write_text(json.dumps(audit), encoding="utf-8")
    tf = tmp_path / "triage.yaml"
    b404 = _by_rule(findings, "B404")["id"]

    assert tr.main(["add", str(fj), "--id", b404, "--status", "false_positive", "--reason", "import",
                    "--by", "Oscar", "--triage-file", str(tf)]) == 0
    assert tr.main(["add", str(fj), "--id", b404, "--status", "false_positive", "--reason", "",
                    "--by", "Oscar", "--triage-file", str(tf)]) == 2
    capsys.readouterr()
    assert tr.main(["list", str(fj), "--triage-file", str(tf)]) == 0
    listed = capsys.readouterr().out
    assert "[falso positivo]" in listed and "(+1 apontamento(s))" in listed
    assert json.loads(fj.read_text(encoding="utf-8")) == audit          # list não grava nada

    assert tr.main(["apply", str(fj), "--triage-file", str(tf)]) == 0
    applied = json.loads(fj.read_text(encoding="utf-8"))
    assert applied["triage"]["false_positive"] == 1
    assert next(f for f in applied["findings"] if f["id"] == b404)["status"] == "False Positive"
    assert b404 not in {i for a in applied["remediation"] for i in a["finding_ids"]}
    assert applied["correlation"]["triaged"] == 1
    assert {p.name for p in out.glob("*.md")} == {"report.md", "executive.md", "remediation-plan.md"}
    assert "## 5. Achados triados" in (out / "report.md").read_text(encoding="utf-8")


def test_default_path(tmp_path):
    assert tr.default_path("C:/projetos/Minha Loja", tmp_path) == tmp_path / "triage" / "minha-loja.yaml"
