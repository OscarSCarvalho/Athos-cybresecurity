"""Adaptador Bandit com saída real (Bandit 1.9.4 no app vulnerável de teste)."""
import json

from conftest import load_raw
from modules.code_security import bandit_adapter as bandit
from scripts.normalize_results import normalize


def test_bandit_normaliza_para_schema(vulnerable_app):
    findings = normalize("bandit", load_raw("bandit_report.json", vulnerable_app), vulnerable_app)
    by = {f["tool"]["rule_id"]: f for f in findings}
    assert set(by) == {"B404", "B602", "B608", "B307"}
    shell = by["B602"]
    assert shell["id"].startswith("ATH-BD-")
    assert shell["severity"] == "High"
    assert shell["cwe"] == ["CWE-78"]
    assert shell["file"] == "app.py"
    assert shell["location"]["start_line"] == 16
    assert "confiança HIGH" in shell["evidence"]
    assert by["B608"]["cwe"] == ["CWE-89"] and by["B608"]["severity"] == "Medium"
    assert by["B404"]["severity"] == "Low"


def test_bandit_nao_copia_codigo(vulnerable_app):
    raw = load_raw("bandit_report.json", vulnerable_app)
    raw["results"][0]["code"] = 'password = "SenhaSecreta123"'
    assert "SenhaSecreta123" not in json.dumps(normalize("bandit", raw, vulnerable_app))


def test_sanitize_raw_remove_trechos_de_codigo(vulnerable_app):
    raw = load_raw("bandit_report.json", vulnerable_app)
    assert any("code" in r for r in raw["results"])
    clean = bandit.sanitize_raw(raw)
    assert not any("code" in r for r in clean["results"])
    assert bandit.sanitize_raw(None) is None


def test_bandit_comando_exclui_pastas(tmp_path):
    settings = {"scan": {"exclude_dirs": [".venv", "node_modules"]}}
    cmd = bandit.build_command("bandit", tmp_path, tmp_path / "b.json", settings)
    assert "--exit-zero" in cmd
    assert cmd[cmd.index("-x") + 1] == "*/.venv/*,*/node_modules/*"
    assert "-x" not in bandit.build_command("bandit", tmp_path, tmp_path / "b.json", {})


def test_bandit_saida_vazia(vulnerable_app):
    assert normalize("bandit", None, vulnerable_app) == []
    assert normalize("bandit", {"results": []}, vulnerable_app) == []
