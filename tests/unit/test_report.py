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


# --------------------------------------------------------------------------- #
# Fase 7b: triagem e reteste nos relatórios
# --------------------------------------------------------------------------- #
from datetime import date  # noqa: E402

from scripts import triage as tr  # noqa: E402
from scripts.correlate import correlate  # noqa: E402


def _triaged_audit(target):
    audit = _code_audit(target)
    findings = audit["findings"]
    groups = correlate(findings)
    secret = next(f for f in findings if f["tool"]["name"] == "gitleaks")
    b404 = next(f for f in findings if f["tool"]["rule_id"] == "B404")
    entries = [{"fingerprint": secret["fingerprint"], "status": "accepted_risk", "reason": "chave de teste",
                "decided_by": "Oscar", "decided_at": "2026-12-24", "expires_at": "2027-01-31"},
               {"fingerprint": b404["fingerprint"], "status": "false_positive", "reason": "só o import",
                "decided_by": "Oscar", "decided_at": "2026-12-24"},
               {"fingerprint": "x", "tool": "bandit", "rule_id": "B999", "file": "app.py", "title": "Antiga",
                "status": "accepted_risk", "reason": "r", "decided_by": "Oscar", "expires_at": "2026-01-01"}]
    audit["triage"] = {"file": "vapp.yaml", **tr.apply(findings, groups, entries, date(2026, 12, 24))}
    return audit


def test_tecnico_separa_triados(vulnerable_app):
    md = render(_triaged_audit(vulnerable_app))
    triados = md.split("## 5. Achados triados")[1].split("## 6.")[0]
    assert "risco aceito por Oscar em 2026-12-24: chave de teste (vale até 2027-01-31)" in triados
    assert "falso positivo por Oscar" in triados
    assert "Decisões vencidas (revisar)" in triados
    achados = md.split("## 4. Achados")[1].split("## 5.")[0]
    assert "B404" not in achados and "gitleaks" not in achados
    assert "| **Total** | **3** | **7** |" in md
    assert "2 problema(s) triados" in md


def test_executivo_ignora_triados_no_nivel_de_risco(vulnerable_app):
    md = gr.render_executive(_triaged_audit(vulnerable_app))
    assert "🟠 Alto" in md                       # o segredo foi aceito como risco: não puxa para Crítico
    assert "Segredos expostos" not in md.split("## 2.")[1].split("## 3.")[0]
    assert "Outros 2 problema(s) foram analisados pela equipe" in md
    assert "1 decisão(ões) de triagem venceram" in md
    plan = gr.render_remediation(_triaged_audit(vulnerable_app))
    assert "Revogar e trocar a credencial" not in plan and "B404" not in plan


def test_relatorio_de_reteste(vulnerable_app, tmp_path):
    from scripts.retest import compare

    audit = _code_audit(vulnerable_app, [{"tool": "semgrep", "status": "success", "operation": "sast"}])
    baseline = {**audit, "audit_id": "20261223-000000-vapp", "created_at": "2026-12-23T08:00:00+00:00"}
    current = [f for f in audit["findings"] if f["tool"]["name"] != "semgrep"]
    audit["retest"] = compare(baseline, current, audit["tool_results"])
    md = gr.render_retest(audit)
    assert "`20261223-000000-vapp` (2026-12-23 08:00 UTC)" in md
    assert f"| ✅ Corrigidos | {audit['retest']['counts']['fixed']} |" in md and audit["retest"]["counts"]["fixed"] == 2
    assert "Nenhum achado novo." in md
    assert "$" not in md
    assert "Reteste** em relação à auditoria de 2026-12-23 08:00 UTC" in gr.render_executive(audit)
    assert "retest.md" in render(audit)
    paths = gr.write_reports(audit, tmp_path)
    assert paths["retest"].name == "retest.md" and paths["retest"].exists()


# --------------------------------------------------------------------------- #
# Fase 8a: ajustes vistos no Juice Shop
# --------------------------------------------------------------------------- #
def _g(title, category="infrastructure_security", severity="Critical", file="a.tf", test_only=False, fid="x"):
    return {"primary_id": fid, "finding_ids": [fid], "title": title, "category": category, "severity": severity,
            "file": file, "start_line": 1, "cwe": [], "tools": ["trivy-config"], "multiple_tools": False,
            "test_only": test_only}


def test_principais_riscos_sao_diferentes_e_teste_vem_por_ultimo():
    groups = [_g("Use of plain HTTP. (aws_lb_listener.http)", file=f"c{i}.tf", fid=f"h{i}") for i in range(4)]
    groups += [_g("crypto-js 3.3.0: CVE A", "dependency_security", fid="c1"),
               _g("crypto-js 3.3.0: CVE B", "dependency_security", fid="c2"),
               _g("Segredo de teste", "secrets", "High", "test/a.ts", test_only=True, fid="t")]
    md = gr._top_risks(groups, {})
    assert md.count("Use of plain HTTP") == 1 and "(+3 outro(s) local(is))" in md
    assert md.count("crypto-js") == 1 and "(+1 outro(s) local(is))" in md
    assert "Segredo de teste" not in md                          # só teste: fica de fora quando há outros
    assert "Segredo de teste" in gr._top_risks([groups[-1]], {})


def test_primeiras_acoes_pulam_as_de_teste():
    actions = [{"id": "ACT-01", "priority": "P1", "title": "Teste", "finding_ids": ["a"], "test_only": True},
               {"id": "ACT-02", "priority": "P2", "title": "Real", "finding_ids": ["b"], "test_only": False}]
    md = gr._first_actions(actions)
    assert "Real" in md and "Teste" not in md


def test_tecnico_marca_arquivo_de_teste(vulnerable_app):
    audit = _code_audit(vulnerable_app)
    for f in audit["findings"]:
        f["context"] = "test"
    assert "| Contexto | arquivo de teste/exemplo" in render(audit)
