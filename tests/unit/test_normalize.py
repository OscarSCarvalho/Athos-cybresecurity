import json

import pytest
from jsonschema import ValidationError

from conftest import load_raw
from scripts.common import load_config, validate
from scripts.normalize_results import dedupe, normalize, sort_findings, summarize

SEVERITY = load_config("severity")


def test_gitleaks_normaliza_para_schema(vulnerable_app):
    findings = normalize("gitleaks", load_raw("gitleaks_report.json", vulnerable_app), vulnerable_app)
    assert len(findings) == 1
    f = findings[0]
    assert f["id"].startswith("ATH-GL-")
    assert f["file"] == "app.py"
    assert f["location"]["start_line"] == 10
    assert f["severity"] == "High"
    assert f["cwe"] == ["CWE-798"]
    assert f["verification"] == "detected"


def test_gitleaks_nunca_revela_segredo(vulnerable_app):
    """Mesmo se o Gitleaks rodar sem --redact, o valor não pode chegar ao finding."""
    secret = "Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG"
    raw = load_raw("gitleaks_report.json", vulnerable_app)
    raw[0]["Secret"] = secret
    raw[0]["Match"] = f'payment_api_key = "{secret}"'
    findings = normalize("gitleaks", raw, vulnerable_app)
    assert secret not in json.dumps(findings)


def test_semgrep_normaliza_para_schema(vulnerable_app):
    findings = normalize("semgrep", load_raw("semgrep_report.json", vulnerable_app), vulnerable_app)
    by_rule = {f["tool"]["rule_id"].rsplit(".", 1)[-1]: f for f in findings}
    assert set(by_rule) == {"subprocess-shell-true", "eval-usage"}
    shell = by_rule["subprocess-shell-true"]
    assert shell["severity"] == "High"          # ERROR -> High
    assert shell["cwe"] == ["CWE-78"]
    assert shell["file"] == "app.py"
    assert by_rule["eval-usage"]["severity"] == "Medium"  # WARNING -> Medium
    assert shell["tool"]["version"] == "1.190.0"


def test_semgrep_nao_copia_trecho_de_codigo(vulnerable_app):
    raw = load_raw("semgrep_report.json", vulnerable_app)
    raw["results"][0]["extra"]["lines"] = 'password = "SenhaSecreta123"'
    assert "SenhaSecreta123" not in json.dumps(normalize("semgrep", raw, vulnerable_app))


def test_saida_vazia(vulnerable_app):
    assert normalize("gitleaks", [], vulnerable_app) == []
    assert normalize("gitleaks", None, vulnerable_app) == []
    assert normalize("semgrep", {"results": []}, vulnerable_app) == []


def test_ferramenta_sem_adaptador(vulnerable_app):
    with pytest.raises(ValueError):
        normalize("checkov", {}, vulnerable_app)


def test_fingerprint_estavel_e_dedupe(vulnerable_app):
    raw = load_raw("semgrep_report.json", vulnerable_app)
    a = normalize("semgrep", raw, vulnerable_app)
    b = normalize("semgrep", raw, vulnerable_app)
    assert [f["id"] for f in a] == [f["id"] for f in b]
    assert len(dedupe(a + b)) == len(a)


def test_ordenacao_e_resumo(vulnerable_app):
    findings = normalize("semgrep", load_raw("semgrep_report.json", vulnerable_app), vulnerable_app)
    findings += normalize("gitleaks", load_raw("gitleaks_report.json", vulnerable_app), vulnerable_app)
    ordered = sort_findings(findings)
    assert [f["severity"] for f in ordered] == ["High", "High", "Medium"]
    assert summarize(ordered) == {"total": 3, "by_severity": {
        "Critical": 0, "High": 2, "Medium": 1, "Low": 0, "Informational": 0}}


def test_schema_rejeita_severidade_invalida(vulnerable_app):
    f = normalize("gitleaks", load_raw("gitleaks_report.json", vulnerable_app), vulnerable_app)[0]
    f["severity"] = "Grave"
    with pytest.raises(ValidationError):
        validate(f, "finding")
