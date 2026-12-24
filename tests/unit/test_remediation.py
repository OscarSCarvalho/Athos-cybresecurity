"""Plano de remediação: achados viram ações ordenadas por prioridade."""
from pathlib import Path

from conftest import PROJECTS, load_raw
from scripts.correlate import correlate
from scripts.normalize_results import dedupe, normalize, sort_findings
from scripts.remediation import build_actions, priority

FIXES = {"CWE-78": "Use lista de argumentos.", "CWE-89": "Use consulta parametrizada."}


def _f(fid, category="code_security", severity="High", line=16, cwe=("CWE-78",), rec="Revisar o trecho apontado.",
       file="app.py", **extra):
    return {"id": fid, "title": f"t-{fid}", "category": category, "severity": severity, "cwe": list(cwe),
            "file": file, "location": {"start_line": line, "end_line": line, "endpoint": None},
            "tool": {"name": "semgrep", "rule_id": fid}, "fingerprint": fid, "recommendation": rec,
            "cve": None, **extra}


def _dep(fid, cve, severity, fixed, version="4.17.15", name="lodash"):
    return _f(fid, category="dependency_security", severity=severity, line=None, cwe=(), file="package-lock.json",
              cve=cve, rec="Atualize.", package={"ecosystem": "npm", "name": name, "version": version,
                                                 "fixed_version": fixed})


def test_prioridades():
    assert priority("Critical", "cloud_security") == "P1"
    assert priority("High", "secrets") == "P1"            # credencial exposta: imediata
    assert priority("High", "code_security") == "P2"
    assert priority("Medium", "web_security") == "P3"
    assert priority("Low", "secrets") == "P4"
    assert priority("Informational", "web_security") == "P4"


def test_dependencia_uma_acao_por_pacote_com_a_maior_versao_corrigida():
    findings = [_dep("a", "CVE-1", "High", "4.17.19"), _dep("b", "CVE-2", "Medium", "4.17.21"),
                _dep("c", "CVE-3", "Low", None), _dep("d", "CVE-4", "High", "6.0.0", name="pyyaml", version="5.3")]
    actions = build_actions(findings, fixes=FIXES)
    lodash = next(a for a in actions if "lodash" in a["title"])
    assert lodash["title"] == "Atualizar lodash 4.17.15 para 4.17.21 ou superior (package-lock.json)"
    assert lodash["cves"] == ["CVE-1", "CVE-2", "CVE-3"] and lodash["problems"] == 3
    assert lodash["notes"] and "não têm versão corrigida" in lodash["notes"][0]
    assert lodash["severity"] == "High" and lodash["priority"] == "P2"
    assert len(actions) == 2


def test_dependencia_sem_correcao():
    actions = build_actions([_dep("a", "CVE-1", "Medium", None)], fixes=FIXES)
    assert actions[0]["title"].startswith("Substituir ou mitigar lodash 4.17.15")


def test_codigo_usa_correcao_padrao_quando_a_ferramenta_e_generica():
    actions = build_actions([_f("a"), _f("b", line=23, cwe=["CWE-89"]), _f("c", line=30, cwe=["CWE-1"])], fixes=FIXES)
    texts = {a["locations"][0]: a["action"] for a in actions}
    assert texts["app.py:16"].startswith("Use lista de argumentos.")
    assert texts["app.py:23"].startswith("Use consulta parametrizada.")
    assert texts["app.py:30"] == "Revisar o trecho apontado."          # sem correção-padrão: mantém


def test_recomendacao_especifica_da_ferramenta_tem_preferencia():
    actions = build_actions([_f("a"), _f("b", rec="Troque os.system por subprocess.run([...]).")], fixes=FIXES)
    assert len(actions) == 1 and actions[0]["action"] == "Troque os.system por subprocess.run([...])."


def test_segredo_vem_primeiro_e_cloud_agrupa_por_regra():
    cloud = [_f(f"p{i}", category="cloud_security", severity="Medium", line=None, cwe=(), file=None,
                rec="Remova permissões.", tool={"name": "prowler", "rule_id": "iam_unused"}) for i in range(3)]
    secret = _f("gl", category="secrets", line=10, cwe=["CWE-798"], rec="Revogue a credencial.")
    actions = build_actions([*cloud, _f("code"), secret], fixes=FIXES)
    assert actions[0]["title"] == "Revogar e trocar a credencial exposta em app.py:10"
    assert [a["id"] for a in actions] == ["ACT-01", "ACT-02", "ACT-03"]
    iam = next(a for a in actions if a["category"] == "cloud_security")
    assert iam["problems"] == 3 and len(iam["finding_ids"]) == 3


def test_muitos_locais_sao_resumidos():
    findings = [_f(f"x{i}", category="infrastructure_security", severity="Low", line=None, cwe=(),
                   file=f"k8s/app{i:02d}.yaml", rec="Defina limites.") for i in range(13)]
    for f in findings:
        f["title"] = "Container sem limites"
    actions = build_actions(findings, fixes=FIXES)
    assert len(actions) == 1 and len(actions[0]["locations"]) == 10 and actions[0]["more_locations"] == 3


def test_auditoria_real_de_codigo_cobre_todos_os_achados(vulnerable_app):
    findings = sort_findings(dedupe(
        normalize("semgrep", load_raw("semgrep_report.json", vulnerable_app), vulnerable_app)
        + normalize("bandit", load_raw("bandit_report.json", vulnerable_app), vulnerable_app)
        + normalize("gitleaks", load_raw("gitleaks_report.json", vulnerable_app), vulnerable_app)))
    actions = build_actions(findings, correlate(findings))
    assert sorted(i for a in actions for i in a["finding_ids"]) == sorted(f["id"] for f in findings)
    assert actions[0]["priority"] == "P1" and actions[0]["category"] == "secrets"
    shell = next(a for a in actions if a["locations"] == ["app.py:16"])
    assert "shell=False" in shell["action"]                              # correção-padrão do CWE-78


def test_iac_real_mesma_falha_em_varios_arquivos_e_uma_acao(tmp_path):
    target = Path(PROJECTS / "vulnerable_infra")
    findings = sort_findings(dedupe(normalize("trivy-config", load_raw("trivy_config_report.json", target), target)
                                    + normalize("checkov", load_raw("checkov_report.json", target), target)))
    actions = build_actions(findings)
    assert sorted(i for a in actions for i in a["finding_ids"]) == sorted(f["id"] for f in findings)
    assert len(actions) <= len(findings)
    assert actions == sorted(actions, key=lambda a: a["priority"])


def test_acao_so_de_teste_vem_depois_na_mesma_prioridade():
    real = _f("real", line=5)
    fake = _f("fake", line=6, file="test/a.py", context="test")
    actions = build_actions([fake, real], fixes=FIXES)
    assert [a["test_only"] for a in actions] == [False, True]
    assert any("arquivos de teste" in n for n in actions[1]["notes"])
