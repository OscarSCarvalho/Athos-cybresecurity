"""Fluxo completo com saídas reais das ferramentas gravadas como fixtures (sem rede)."""
import json
import subprocess

import pytest

from conftest import load_raw
from scripts import run_audit as ra
from scripts.authorization import AuthorizationError
from scripts.check_tools import docker_image_present, find_binary

SECRET = "Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG"
# ferramenta -> (opção que recebe o arquivo de saída, fixture com a saída real)
RAW = {
    "gitleaks": ("--report-path", "gitleaks_report.json"),
    "semgrep": ("--output", "semgrep_report.json"),
    "bandit": ("-o", "bandit_report.json"),
    "osv-scanner": ("--output-file", "osv_scanner_report.json"),
    "trivy": ("--output", "trivy_report.json"),
}


@pytest.fixture
def tools_installed(monkeypatch):
    def fake_check(name, cfg, env=None):
        return {"tool": name, "installed": True, "path": f"/usr/bin/{name}", "version": "test",
                "implemented": True, "install_hint": None}
    monkeypatch.setattr(ra, "check_tool", fake_check)


def tool_of(cmd):
    """Nome da ferramenta: o Semgrep é chamado por scripts/semgrep_scan.py (Docker)."""
    if any(str(part).endswith("semgrep_scan.py") for part in cmd):
        return "semgrep"
    return cmd[0].rsplit("/", 1)[-1]


def make_runner(target, calls):
    """Simula a ferramenta gravando a saída bruta real no caminho pedido."""
    def runner(cmd, timeout):
        calls.append(cmd)
        tool = tool_of(cmd)
        flag, name = RAW[tool]
        with open(cmd[cmd.index(flag) + 1], "w", encoding="utf-8") as fh:
            json.dump(load_raw(name, target), fh)
        return (1 if tool == "osv-scanner" else 0), ""   # OSV sai com 1 quando acha vulnerabilidades
    return runner


def test_auditoria_completa(vulnerable_app, valid_auth, tools_installed, tmp_path):
    calls = []
    out = ra.run_audit(vulnerable_app, valid_auth, output_dir=tmp_path / "reports",
                       runner=make_runner(vulnerable_app, calls))
    assert sorted(tool_of(c) for c in calls) == sorted(RAW)
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    # 1 Gitleaks + 2 Semgrep + 4 Bandit + 8 dependências (OSV e Trivy unificados)
    assert audit["summary"]["total"] == 15
    assert {r["status"] for r in audit["tool_results"]} == {"success"}
    assert audit["authorization"]["approved_by"] == "Responsável de Teste"
    assert any("OSV-Scanner" in item for item in audit["limitations"])

    report = (out / "report.md").read_text(encoding="utf-8")
    assert "não** é uma certificação" in report
    for prefix in ("ATH-GL-", "ATH-SG-", "ATH-BD-", "ATH-OSV-"):
        assert prefix in report
    assert "CVE-2020-1747" in report

    # Fase 7a: correlação e plano de remediação gravados e os três relatórios gerados
    corr = audit["correlation"]
    assert corr["total"] < audit["summary"]["total"] and corr["multiple_tools"] >= 1
    assert sorted(i for g in corr["groups"] for i in g["finding_ids"]) == sorted(f["id"] for f in audit["findings"])
    assert sorted(i for a in audit["remediation"] for i in a["finding_ids"]) == sorted(f["id"] for f in audit["findings"])
    assert audit["remediation"][0]["priority"] == "P1"
    assert "Relatório Executivo" in (out / "executive.md").read_text(encoding="utf-8")
    assert "ACT-01" in (out / "remediation-plan.md").read_text(encoding="utf-8")

    sarif = json.loads((out / "findings.sarif").read_text(encoding="utf-8"))
    assert sum(len(r["results"]) for r in sarif["runs"]) == 15
    bandit_raw = json.loads((out / "raw" / "bandit.json").read_text(encoding="utf-8"))
    assert not any("code" in r for r in bandit_raw["results"])     # trechos de código removidos

    log = [json.loads(line) for line in (out / "audit-log.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [e["event"] for e in log][0] == "audit_started"
    assert log[-1]["event"] == "audit_finished"

    # O segredo do app de teste não pode aparecer em nenhum artefato gerado
    for file in out.rglob("*"):
        if file.is_file():
            assert SECRET not in file.read_text(encoding="utf-8"), file


def test_bloqueia_sem_autorizacao_e_nao_executa_nada(vulnerable_app, valid_auth, tools_installed, tmp_path):
    calls = []
    with pytest.raises(AuthorizationError):
        ra.run_audit(vulnerable_app, {**valid_auth, "authorized": False},
                     output_dir=tmp_path / "reports", runner=make_runner(vulnerable_app, calls))
    assert calls == []
    assert not (tmp_path / "reports").exists()


def test_bloqueia_se_uma_operacao_estiver_fora_do_escopo(vulnerable_app, valid_auth, tools_installed, tmp_path):
    calls = []
    with pytest.raises(AuthorizationError, match="sast"):
        ra.run_audit(vulnerable_app, {**valid_auth, "operations": ["secrets_scan"]},
                     output_dir=tmp_path, runner=make_runner(vulnerable_app, calls))
    assert calls == []


def test_escopo_restrito_por_operacao(vulnerable_app, valid_auth, tools_installed, tmp_path):
    calls = []
    out = ra.run_audit(vulnerable_app, {**valid_auth, "operations": ["secrets_scan"]},
                       operations=["secrets_scan"], output_dir=tmp_path,
                       runner=make_runner(vulnerable_app, calls))
    assert len(calls) == 1 and "gitleaks" in calls[0][0]
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert audit["authorization"]["operations"] == ["secrets_scan"]


def test_operacao_nao_implementada(vulnerable_app, valid_auth, tools_installed, tmp_path):
    with pytest.raises(AuthorizationError, match="dast"):
        ra.run_audit(vulnerable_app, valid_auth, operations=["dast"], output_dir=tmp_path)


def test_ferramenta_nao_instalada_nao_derruba_auditoria(vulnerable_app, valid_auth, monkeypatch, tmp_path):
    monkeypatch.setattr(ra, "check_tool", lambda name, cfg, env=None: {
        "installed": False, "path": None, "version": None, "install_hint": "pip install x"})
    out = ra.run_audit(vulnerable_app, valid_auth, output_dir=tmp_path, runner=lambda c, t: (0, ""))
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert {r["status"] for r in audit["tool_results"]} == {"not_installed"}
    assert audit["summary"]["total"] == 0


def test_falha_da_ferramenta_e_registrada_sem_vazar_segredo(vulnerable_app, valid_auth, tools_installed, tmp_path):
    def broken(cmd, timeout):
        return 2, f"erro fatal: token={SECRET}"
    out = ra.run_audit(vulnerable_app, valid_auth, output_dir=tmp_path, runner=broken)
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert {r["status"] for r in audit["tool_results"]} == {"failed"}
    assert SECRET not in (out / "findings.json").read_text(encoding="utf-8")
    assert SECRET not in (out / "audit-log.jsonl").read_text(encoding="utf-8")


def test_plano_nao_exige_autorizacao(vulnerable_app):
    plan = ra.build_plan(vulnerable_app)
    assert plan["operations_to_approve"] == ["dependency_scan", "sast", "secrets_scan"]
    assert "Nada será executado" in ra.format_plan(plan)


def test_cli_bloqueado_retorna_2(vulnerable_app, tmp_path, capsys):
    auth = tmp_path / "auth.yaml"
    auth.write_text("authorized: false\n", encoding="utf-8")
    code = ra.main(["run", str(vulnerable_app), "--authorization", str(auth), "--output-dir", str(tmp_path)])
    assert code == 2
    assert "BLOQUEADO" in capsys.readouterr().err


def test_osv_sem_manifesto_nao_e_falha(vulnerable_app, valid_auth, tools_installed, tmp_path):
    """OSV-Scanner sai com 128 e sem arquivo quando não acha manifestos: zero achados, não erro."""
    out = ra.run_audit(vulnerable_app, valid_auth, operations=["dependency_scan"], output_dir=tmp_path,
                       runner=lambda cmd, timeout: (128 if "osv-scanner" in cmd[0] else 0, ""))
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    osv = next(r for r in audit["tool_results"] if r["tool"] == "osv-scanner")
    assert osv["status"] == "success" and osv["findings_count"] == 0 and osv["raw_output"] is None


def test_bloqueio_sugere_operations(vulnerable_app, valid_auth, tools_installed, tmp_path):
    with pytest.raises(AuthorizationError, match="--operations"):
        ra.run_audit(vulnerable_app, {**valid_auth, "operations": ["sast", "secrets_scan"]},
                     output_dir=tmp_path, runner=lambda c, t: pytest.fail("não deveria executar"))


def _semgrep_image_ok() -> bool:
    docker = find_binary("docker")
    return bool(docker) and docker_image_present(docker, ra.load_config("tools")["tools"]["semgrep"]["docker_image"])


@pytest.mark.skipif(not (find_binary("gitleaks") and _semgrep_image_ok()),
                    reason="Gitleaks ou a imagem Docker do Semgrep ausentes")
def test_execucao_real_das_ferramentas(vulnerable_app, valid_auth, tmp_path, monkeypatch):
    """Roda Gitleaks e Semgrep (Docker, sem rede) de verdade, com regras locais (offline)."""
    from conftest import FIXTURES
    from scripts import common

    original = common.load_config

    def patched(name):
        cfg = original(name)
        if name == "settings":
            cfg["semgrep"]["config"] = str(FIXTURES / "semgrep_rules.yml")
        return cfg
    monkeypatch.setattr(ra, "load_config", patched)

    out = ra.run_audit(vulnerable_app, valid_auth, output_dir=tmp_path)
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert {r["status"] for r in audit["tool_results"]} == {"success"}
    assert audit["summary"]["total"] >= 3
    semgrep = next(r for r in audit["tool_results"] if r["tool"] == "semgrep")
    assert semgrep["version"] == ra.load_config("tools")["tools"]["semgrep"]["docker_image"].rsplit(":", 1)[-1]
    rules = {f["tool"]["rule_id"] for f in audit["findings"] if f["tool"]["name"] == "semgrep"}
    assert "athos-test.python.subprocess-shell-true" in rules          # sem o prefixo da pasta montada
    left = subprocess.run(["docker", "ps", "-aq", "--filter", "label=athos=semgrep"], capture_output=True, text=True)
    assert left.stdout.strip() == ""
    for file in out.rglob("*"):
        if file.is_file():
            assert SECRET not in file.read_text(encoding="utf-8"), file


@pytest.mark.skipif(not (find_binary("gitleaks") and find_binary("bandit")),
                    reason="Gitleaks e Bandit não instalados")
def test_execucao_real_bandit_e_gitleaks(vulnerable_app, valid_auth, tmp_path):
    """Roda Bandit e Gitleaks de verdade (offline). Semgrep entra se estiver instalado."""
    out = ra.run_audit(vulnerable_app, valid_auth, operations=["sast", "secrets_scan"], output_dir=tmp_path)
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    status = {r["tool"]: r["status"] for r in audit["tool_results"]}
    assert status["bandit"] == "success" and status["gitleaks"] == "success"
    assert any(f["tool"]["rule_id"] == "B602" for f in audit["findings"])
    for file in out.rglob("*"):
        if file.is_file():
            assert SECRET not in file.read_text(encoding="utf-8"), file


@pytest.mark.skipif(not (find_binary("osv-scanner") and find_binary("trivy")),
                    reason="OSV-Scanner e Trivy não instalados")
def test_execucao_real_sca(tmp_path):
    """Roda OSV-Scanner e Trivy de verdade. Precisa de internet (OSV.dev e banco do Trivy)."""
    project = tmp_path / "deps"
    project.mkdir()
    (project / "requirements.txt").write_text("pyyaml==5.3\n", encoding="utf-8")
    auth = {"authorized": True, "project": {"name": "deps", "target_path": str(project)},
            "approved_by": "Responsável de Teste", "approved_at": "2026-12-23",
            "operations": ["dependency_scan"]}
    out = ra.run_audit(project, auth, operations=["dependency_scan"], output_dir=tmp_path / "reports")
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert {r["tool"]: r["status"] for r in audit["tool_results"]} == {
        "osv-scanner": "success", "trivy": "success"}
    assert "CVE-2020-1747" in {f["cve"] for f in audit["findings"]}
    assert len({f["fingerprint"] for f in audit["findings"]}) == len(audit["findings"])
