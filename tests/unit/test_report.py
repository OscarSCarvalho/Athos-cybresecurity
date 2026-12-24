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


# --------------------------------------------------------------------------- #
# Fase 7a: correlação no relatório técnico, relatório executivo e plano de remediação
# --------------------------------------------------------------------------- #
import json  # noqa: E402

from scripts import generate_report as gr  # noqa: E402

SECRET = "Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG"


def _code_audit(target, tool_results=None):
    findings = (normalize("semgrep", load_raw("semgrep_report.json", target), target)
                + normalize("bandit", load_raw("bandit_report.json", target), target)
                + normalize("gitleaks", load_raw("gitleaks_report.json", target), target))
    audit = _audit(findings, target)
    audit["authorization"]["operations"] = ["sast", "secrets_scan"]
    audit["tool_results"] = tool_results or []
    return audit


def test_tecnico_agrupa_apontamentos_da_mesma_linha(vulnerable_app):
    md = render(_code_audit(vulnerable_app))
    assert "| **Total** | **5** | **7** |" in md                 # 5 problemas, 7 apontamentos
    assert "**Também apontado por:**" in md
    assert "apontado por 2 ferramentas (bandit, semgrep)" in md
    assert md.count("### [") == 5


def test_executivo_em_linguagem_simples(vulnerable_app):
    md = gr.render_executive(_code_audit(vulnerable_app))
    assert "# Relatório Executivo de Segurança — vapp" in md
    assert "🔴 Crítico" in md                                     # há credencial exposta
    assert "| Segredos expostos | 1 | Alta |" in md and "| Código-fonte |" in md
    assert "tomar controle da máquina" in md                    # explicação do CWE-78
    assert "Revogar e trocar a credencial exposta em app.py:10" in md
    assert "código-fonte, segredos no código" in md
    assert "2026-12-20 00:00 UTC" in md
    assert "**não** é uma certificação" in md
    assert "$" not in md


def test_executivo_niveis_de_risco():
    g = lambda sev, cat="code_security": {"severity": sev, "category": cat}  # noqa: E731
    assert gr.risk_level([g("Critical")])[1] == "Crítico"
    assert gr.risk_level([g("Low", "secrets")])[1] == "Crítico"
    assert gr.risk_level([g("High"), g("Low")])[1] == "Alto"
    assert gr.risk_level([g("Medium")])[1] == "Moderado"
    assert gr.risk_level([g("Low"), g("Informational")])[1] == "Baixo"
    assert gr.risk_level([])[1] == "Baixo"


def test_executivo_avisa_ferramenta_que_nao_rodou(vulnerable_app):
    results = [{"tool": "semgrep", "status": "not_installed", "operation": "sast"},
               {"tool": "bandit", "status": "success", "operation": "sast"}]
    md = gr.render_executive(_code_audit(vulnerable_app, results))
    assert "Resultado incompleto:** 1 ferramenta(s) não rodaram: semgrep (não instalada)" in md


def test_executivo_e_plano_sem_achados(tmp_path):
    audit = _audit([], tmp_path)
    assert "🟢 Baixo" in gr.render_executive(audit)
    assert "Nenhuma ação necessária" in gr.render_remediation(audit)


def test_plano_de_remediacao(vulnerable_app):
    md = gr.render_remediation(_code_audit(vulnerable_app))
    assert "# Plano de Remediação — vapp" in md
    assert "### ACT-01 — Revogar e trocar a credencial exposta em app.py:10" in md
    assert "**Prioridade:** P1 (Imediata)" in md
    assert "shell=False" in md
    assert "$" not in md


def test_relatorios_nao_vazam_segredo(vulnerable_app):
    audit = _code_audit(vulnerable_app)
    for f in audit["findings"]:
        f["title"] += f" token={SECRET}"
        f["recommendation"] = f"use token={SECRET}"
    for fn in (render, gr.render_executive, gr.render_remediation):
        assert SECRET not in fn(audit), fn.__name__


def test_cli_gera_os_tres_relatorios(vulnerable_app, tmp_path):
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps(_code_audit(vulnerable_app)), encoding="utf-8")
    assert gr.main([str(findings)]) == 0
    assert {p.name for p in tmp_path.glob("*.md")} == {"report.md", "executive.md", "remediation-plan.md"}
