"""Correlação: apontamentos de ferramentas diferentes sobre o mesmo ponto viram um problema só."""
from conftest import load_raw
from scripts.correlate import correlate, summarize_groups
from scripts.normalize_results import normalize, sort_findings


def _f(fid, tool, category="code_security", severity="High", file="app.py", line=16, cwe=("CWE-78",), **extra):
    return {"id": fid, "title": f"t-{fid}", "category": category, "severity": severity, "cwe": list(cwe),
            "file": file, "location": {"start_line": line, "end_line": line, "endpoint": None},
            "tool": {"name": tool, "rule_id": fid}, "fingerprint": fid, **extra}


def test_mesma_linha_e_mesma_falha_vira_um_grupo():
    groups = correlate([_f("a", "semgrep"), _f("b", "bandit"), _f("c", "semgrep", line=23, cwe=["CWE-89"])])
    assert [g["finding_ids"] for g in groups] == [["a", "b"], ["c"]]
    assert groups[0]["tools"] == ["bandit", "semgrep"] and groups[0]["multiple_tools"]
    assert not groups[1]["multiple_tools"]


def test_principal_e_o_mais_grave_e_segredo_ganha_no_empate():
    groups = correlate([_f("baixo", "bandit", severity="Low"), _f("alto", "semgrep")])
    assert groups[0]["primary_id"] == "alto" and groups[0]["severity"] == "High"
    groups = correlate([_f("sg", "semgrep", cwe=["CWE-798"], line=10),
                        _f("gl", "gitleaks", category="secrets", cwe=["CWE-798"], line=10)])
    assert len(groups) == 1 and groups[0]["primary_id"] == "gl" and groups[0]["category"] == "secrets"


def test_segredo_e_codigo_sem_cwe_em_comum_ficam_separados():
    groups = correlate([_f("sg", "semgrep", cwe=["CWE-78"], line=10),
                        _f("gl", "gitleaks", category="secrets", cwe=["CWE-798"], line=10)])
    assert len(groups) == 2


def test_cwe_do_principal_vem_primeiro():
    """O Bandit classifica eval como CWE-78; a explicação deve usar o CWE-95 do Semgrep."""
    groups = correlate([_f("sg", "semgrep", line=28, cwe=["CWE-95"]), _f("bd", "bandit", severity="Medium",
                                                                       line=28, cwe=["CWE-78"])])
    assert groups[0]["cwe"] == ["CWE-95", "CWE-78"]


def test_outras_areas_nao_sao_agrupadas_pela_linha():
    """O Checkov aponta o recurso inteiro (linha 1): problemas diferentes na mesma linha."""
    iac = [_f(i, "checkov", category="infrastructure_security", file="k8s/deployment.yaml", line=1,
              cwe=["CWE-250"]) for i in ("x", "y")]
    sem_linha = [_f("z", "semgrep", line=None), _f("w", "bandit", line=None)]
    assert len(correlate(iac + sem_linha)) == 4


def test_todo_achado_fica_em_exatamente_um_grupo(vulnerable_app):
    findings = sort_findings(normalize("semgrep", load_raw("semgrep_report.json", vulnerable_app), vulnerable_app)
                             + normalize("bandit", load_raw("bandit_report.json", vulnerable_app), vulnerable_app)
                             + normalize("gitleaks", load_raw("gitleaks_report.json", vulnerable_app), vulnerable_app))
    groups = correlate(findings)
    ids = [i for g in groups for i in g["finding_ids"]]
    assert sorted(ids) == sorted(f["id"] for f in findings)
    summary = summarize_groups(groups)
    assert summary["total"] == len(groups) < len(findings)
    assert summary["multiple_tools"] == 2                         # shell=True (linha 16) e eval (linha 28)
    assert [g["severity"] for g in groups] == sorted((g["severity"] for g in groups),
                                                     key=["Critical", "High", "Medium", "Low", "Informational"].index)


def test_lista_vazia():
    assert correlate([]) == []
    assert summarize_groups([])["total"] == 0


def test_grupo_so_de_teste():
    groups = correlate([_f("a", "semgrep", file="test/x.ts", context="test"),
                        _f("b", "bandit", file="test/x.ts", context="test"), _f("c", "semgrep", file="app.py")])
    assert [g["test_only"] for g in groups] == [True, False]
