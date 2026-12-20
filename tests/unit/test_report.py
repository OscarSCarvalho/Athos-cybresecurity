from conftest import load_raw
from scripts.generate_report import render
from scripts.normalize_results import normalize, summarize


def _audit(findings, target):
    return {"audit_id": "teste", "engine_version": "0.1.0", "target": str(target),
            "created_at": "2026-12-20T00:00:00+00:00",
            "authorization": {"approved_by": "Fulano", "approved_at": "2026-12-20",
                              "environment": "local", "operations": ["sast"]},
            "stack": {"languages": {"python": 1}, "frameworks": ["flask"]},
            "tool_results": [], "findings": findings, "summary": summarize(findings),
            "limitations": ["Parcial."]}


def test_relatorio_com_achados(vulnerable_app):
    findings = normalize("semgrep", load_raw("semgrep_report.json", vulnerable_app), vulnerable_app)
    md = render(_audit(findings, vulnerable_app))
    assert "# Relatório Técnico de Segurança" in md
    assert "| High | 1 |" in md and "| Medium | 1 |" in md
    assert "CWE-78" in md
    assert "$" not in md.replace("$FUNC", "")  # nenhum placeholder sobrando


def test_relatorio_sem_achados_avisa_limitacao(tmp_path):
    md = render(_audit([], tmp_path))
    assert "não** garante ausência" in md


def test_relatorio_escapa_pipes_e_mascara(vulnerable_app):
    findings = normalize("semgrep", load_raw("semgrep_report.json", vulnerable_app), vulnerable_app)
    findings[0]["evidence"] = 'a | b api_key="Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG"'
    md = render(_audit(findings, vulnerable_app))
    assert "a \\| b" in md
    assert "Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG" not in md
