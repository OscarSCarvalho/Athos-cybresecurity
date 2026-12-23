"""Fluxo iac_scan: Trivy config, Checkov, Kubescape e a verificação embutida de docker-compose."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import INFRA_SECRETS, load_raw
from scripts import run_audit as ra
from scripts.authorization import AuthorizationError
from scripts.check_tools import check_tool
from scripts.common import load_config

TOOLS = load_config("tools")["tools"]


@pytest.fixture
def tools_installed(monkeypatch):
    def fake_check(name, cfg, env=None):
        path = sys.executable if cfg.get("builtin") else f"/usr/bin/{name}"
        return {"tool": name, "installed": True, "path": path, "version": "test",
                "implemented": True, "install_hint": None}
    monkeypatch.setattr(ra, "check_tool", fake_check)


def iac_runner(project, calls):
    """compose-config: execução REAL. Demais: saídas reais gravadas, com dados sensíveis injetados
    (o engine precisa limpá-los antes de gravar a saída bruta)."""
    def runner(cmd, timeout):
        calls.append(cmd)
        if any("compose_check.py" in part for part in cmd):
            return ra.default_runner(cmd, timeout)
        if any("checkov_scan.py" in part for part in cmd):
            raw = load_raw("checkov_report.json", project)
            check = raw[2]["failed_checks"][0]
            raw = [{"check_type": r["check_type"], "summary": r["summary"],
                    "results": {"failed_checks": r["failed_checks"]}} for r in raw]
            raw[2]["results"]["failed_checks"][0] = {**check, "check_result": {"entity": {"pw": INFRA_SECRETS[2]}}}
            out = Path(cmd[cmd.index("--output") + 1])
        elif "config" in cmd:
            raw = load_raw("trivy_config_report.json", project)
            raw["Results"][0]["Misconfigurations"][0]["CauseMetadata"]["Code"] = {"Lines": [INFRA_SECRETS[0]]}
            out = Path(cmd[cmd.index("--output") + 1])
        else:
            raw = load_raw("kubescape_report.json", project)
            raw["resources"][0]["object"] = {"env": INFRA_SECRETS[1]}
            out = Path(cmd[cmd.index("--output") + 1])
        out.write_text(json.dumps(raw), encoding="utf-8")
        return 0, ""
    return runner


def _no_secret(out: Path):
    for file in out.rglob("*"):
        if file.is_file():
            text = file.read_text(encoding="utf-8")
            assert not any(s in text for s in INFRA_SECRETS), file


def test_auditoria_iac_completa(infra_project, tools_installed, tmp_path):
    project, auth = infra_project
    calls = []
    out = ra.run_audit(project, auth, operations=["iac_scan"], output_dir=tmp_path / "rep",
                       runner=iac_runner(project, calls))
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert [r["tool"] for r in audit["tool_results"]] == ["trivy-config", "checkov", "kubescape", "compose-config"]
    assert all(r["status"] == "success" for r in audit["tool_results"])
    assert audit["summary"]["total"] == 55 and audit["summary"]["by_severity"]["High"] == 8
    assert {f["category"] for f in audit["findings"]} == {"container_security", "infrastructure_security"}
    checkov = next(r for r in audit["tool_results"] if r["tool"] == "checkov")
    assert checkov["version"] == "3.4.16"                                   # lida do relatório
    assert any("Checkov rodou sem rede" in item for item in audit["limitations"])
    assert not any("não foram analisados (operação iac_scan)" in item for item in audit["limitations"])
    assert "entity" not in (out / "raw" / "checkov.json").read_text(encoding="utf-8")
    _no_secret(out)


def test_infra_sem_iac_scan_avisa_no_relatorio(infra_project, tools_installed, tmp_path):
    project, auth = infra_project
    out = ra.run_audit(project, auth, operations=["secrets_scan"], output_dir=tmp_path,
                       runner=lambda c, t: (0, ""))
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert any("não foram analisados (operação iac_scan)" in item for item in audit["limitations"])


def test_iac_scan_nao_autorizado_bloqueia(infra_project, tools_installed, tmp_path):
    project, auth = infra_project
    auth["operations"] = ["secrets_scan"]
    calls = []
    with pytest.raises(AuthorizationError, match="iac_scan"):
        ra.run_audit(project, auth, output_dir=tmp_path / "rep", runner=lambda c, t: calls.append(c) or (0, ""))
    assert calls == [] and not (tmp_path / "rep").exists()


def test_plano_mostra_ferramentas_de_iac(infra_project):
    project, _ = infra_project
    plan = ra.build_plan(project)
    tools = {r["tool"] for r in plan["recommended_tools"] if r["operation"] == "iac_scan"}
    assert tools == {"trivy-config", "checkov", "kubescape", "compose-config"}
    assert "iac_scan" in plan["operations_to_approve"]


# --------------------------------------------------------------------------- #
# Execução real (pula se faltar ferramenta). Kubescape e Trivy baixam as regras públicas
# (precisa de internet); o Checkov roda sem rede.
# --------------------------------------------------------------------------- #
def _ready():
    return all(check_tool(n, TOOLS[n])["installed"] for n in ("trivy-config", "checkov", "kubescape"))


@pytest.mark.skipif(not _ready(), reason="Trivy, Checkov (imagem Docker) ou Kubescape ausentes")
def test_execucao_real_iac(infra_project, tmp_path):
    project, auth = infra_project
    out = ra.run_audit(project, auth, operations=["iac_scan"], output_dir=tmp_path / "rep")
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    status = {r["tool"]: (r["status"], r["error"]) for r in audit["tool_results"]}
    assert all(s == "success" for s, _ in status.values()), status
    titles = {f["title"] for f in audit["findings"]}
    assert "Container Kubernetes privilegiado" in titles
    assert "Security group libera SSH/RDP para a internet (0.0.0.0/0) (aws_security_group.web)" in titles
    assert "Banco de dados com porta publicada em todas as interfaces (serviço db)" in titles
    _no_secret(out)
    left = subprocess.run(["docker", "ps", "-aq", "--filter", "label=athos=checkov"], capture_output=True, text=True)
    assert left.stdout.strip() == ""
