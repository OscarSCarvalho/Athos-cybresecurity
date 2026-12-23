"""Fluxo cloud_audit (Prowler): aprovação explícita de uso único, conferência da conta antes do scan,
limpeza da saída bruta e relatório. A AWS e o Docker são simulados: nenhum teste toca uma conta real."""
import json
import sys
from pathlib import Path

import pytest
import yaml

from scripts import run_audit as ra
from scripts.authorization import AuthorizationError
from tests.unit.test_cloud import FAKE_SECRET, ocsf

ACCOUNT = "123456789012"


@pytest.fixture
def tools_installed(monkeypatch):
    def fake_check(name, cfg, env=None):
        path = sys.executable if cfg.get("builtin") else f"/usr/bin/{name}"
        return {"tool": name, "installed": True, "path": path, "version": "test",
                "implemented": True, "install_hint": None}
    monkeypatch.setattr(ra, "check_tool", fake_check)


@pytest.fixture
def cloud_project(tmp_path):
    project = tmp_path / "laboratorio-aws"
    project.mkdir()
    auth = {"authorized": True, "project": {"name": "laboratorio-aws", "target_path": str(project)},
            "approved_by": "Responsável de Teste", "approved_at": "2026-12-23", "environment": "laboratorio",
            "operations": [],
            "explicit_approvals": [{"operation": "cloud_audit", "provider": "aws", "profile": "athos-prowler",
                                    "account_id": ACCOUNT, "regions": ["us-east-1"], "services": ["iam", "s3"],
                                    "approved_by": "Responsável de Teste", "approved_at": "2026-12-23",
                                    "expires_at": "2099-12-31"}]}
    auth_path = tmp_path / "auth.yaml"
    auth_path.write_text(yaml.safe_dump(auth, allow_unicode=True), encoding="utf-8")
    return project, auth, auth_path


def prowler_runner(calls):
    """Simula o prowler_scan.py: grava uma saída OCSF com a configuração dos recursos (que o engine
    precisa tirar antes de gravar a saída bruta)."""
    def runner(cmd, timeout):
        calls.append(cmd)
        raw = [ocsf("FAIL", "iam_user_hardware_mfa_enabled", f"arn:aws:iam::{ACCOUNT}:user/athos-prowler",
                    "athos-prowler", data={"senha": FAKE_SECRET}),
               ocsf("FAIL", "iam_password_policy_minimum_length_14", f"arn:aws:iam::{ACCOUNT}:root", ACCOUNT,
                    severity="Medium"),
               ocsf("PASS", "s3_bucket_level_public_access_block", "arn:aws:s3:::lab", "lab", service="s3",
                    data={"x": FAKE_SECRET})]
        Path(cmd[cmd.index("--output") + 1]).write_text(json.dumps(raw), encoding="utf-8")
        return 0, ""
    return runner


def run(cloud_project, tmp_path, calls, account=ACCOUNT, profile="athos-prowler"):
    project, auth, auth_path = cloud_project
    asked = []
    out = ra.run_audit(project, auth, operations=["cloud_audit"], output_dir=tmp_path / "rep",
                       runner=prowler_runner(calls), auth_path=auth_path, cloud_profile=profile,
                       cloud_account_of=lambda p: asked.append(p) or account)
    return out, asked


def test_auditoria_cloud_completa(cloud_project, tools_installed, tmp_path):
    calls = []
    out, asked = run(cloud_project, tmp_path, calls)
    assert asked == ["athos-prowler"] and len(calls) == 1
    cmd = calls[0]
    assert cmd[cmd.index("--services") + 1:cmd.index("--output")] == ["iam", "s3"]
    assert not any(p.startswith(("--fixer", "--push-to-cloud")) for p in cmd)

    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert audit["cloud"] == {"provider": "aws", "profile": "athos-prowler", "account_id": ACCOUNT,
                              "regions": ["us-east-1"], "services": ["iam", "s3"]}
    assert audit["tool_results"][0]["status"] == "success" and audit["tool_results"][0]["version"] == "5.55.0"
    assert audit["summary"]["total"] == 2 and audit["summary"]["by_severity"]["High"] == 1
    assert audit["authorization"]["explicit"][0]["cloud"]["account_id"] == ACCOUNT
    assert not any("Nenhuma conta de cloud" in item for item in audit["limitations"])
    assert any("só as regiões us-east-1 e os serviços iam, s3" in item for item in audit["limitations"])
    report = (out / "report.md").read_text(encoding="utf-8")
    assert f"aws {ACCOUNT} (perfil athos-prowler; regiões us-east-1; serviços iam, s3)" in report
    raw = json.loads((out / "raw" / "prowler.json").read_text(encoding="utf-8"))
    assert raw["by_service"]["s3"]["PASS"] == 1
    for file in out.rglob("*"):
        if file.is_file():
            assert FAKE_SECRET not in file.read_text(encoding="utf-8"), file

    # uso único: gravado no arquivo de autorização; a segunda execução é bloqueada
    _, auth, auth_path = cloud_project
    assert yaml.safe_load(auth_path.read_text(encoding="utf-8"))["explicit_approvals"][0]["used_at"]
    with pytest.raises(AuthorizationError, match="já usada"):
        run(cloud_project, tmp_path, calls)
    assert len(calls) == 1


def test_outra_conta_para_antes_de_tudo(cloud_project, tools_installed, tmp_path):
    calls = []
    with pytest.raises(AuthorizationError, match="outra conta"):
        run(cloud_project, tmp_path, calls, account="210987654321")
    _, _, auth_path = cloud_project
    assert calls == [] and not (tmp_path / "rep").exists()
    assert "used_at" not in auth_path.read_text(encoding="utf-8")      # aprovação continua disponível


def test_cloud_audit_exige_perfil_e_pedido_explicito(cloud_project, tools_installed, tmp_path):
    calls = []
    with pytest.raises(AuthorizationError, match="--cloud-profile"):
        run(cloud_project, tmp_path, calls, profile=None)
    project, auth, _ = cloud_project
    auth["operations"] = ["secrets_scan"]
    out = ra.run_audit(project, auth, output_dir=tmp_path / "x", runner=lambda c, t: calls.append(c) or (0, ""))
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert "cloud_audit" not in audit["authorization"]["operations"]   # nunca roda sem ser pedido
    assert audit["cloud"] is None and any("Nenhuma conta de cloud" in i for i in audit["limitations"])
