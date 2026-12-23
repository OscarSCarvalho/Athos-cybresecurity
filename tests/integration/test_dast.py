"""Fluxo DAST/API com aprovação explícita de uso único, contra o laboratório local."""
import json
import sys
from pathlib import Path

import pytest
import yaml

from conftest import load_raw_url
from fixtures.lab_server import SESSION_VALUE, LabHandler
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


def lab_runner(lab_url, calls):
    """Cabeçalhos: execução REAL contra o laboratório. ZAP/Schemathesis: saídas reais gravadas."""
    def runner(cmd, timeout):
        calls.append(cmd)
        if any("http_check.py" in part for part in cmd):
            return ra.default_runner(cmd, timeout)
        if "-autorun" in cmd:
            report = yaml.safe_load(Path(cmd[-1]).read_text(encoding="utf-8"))["jobs"][-1]["parameters"]
            out = Path(report["reportDir"]) / report["reportFile"]
            out.write_text(json.dumps(load_raw_url("zap_report.json", lab_url)), encoding="utf-8")
            return 0, ""
        out = Path(cmd[cmd.index("--report-json-path") + 1])
        out.write_text(json.dumps(load_raw_url("schemathesis_report.json", lab_url)), encoding="utf-8")
        return 1, ""
    return runner


def _write_auth(tmp_path, auth) -> Path:
    path = tmp_path / "auth.yaml"
    path.write_text(yaml.safe_dump(auth, allow_unicode=True), encoding="utf-8")
    return path


def _no_secret(out: Path):
    for file in out.rglob("*"):
        if file.is_file():
            assert SESSION_VALUE not in file.read_text(encoding="utf-8"), file


def test_dast_e_api_completo(web_auth, lab_url, tools_installed, tmp_path):
    project, auth = web_auth
    auth_path = _write_auth(tmp_path, auth)
    calls = []
    out = ra.run_audit(project, auth, operations=["dast", "api_testing"], output_dir=tmp_path / "rep",
                       runner=lab_runner(lab_url, calls), target_url=lab_url, auth_path=auth_path)
    assert len(calls) == 3
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert {r["tool"]: r["status"] for r in audit["tool_results"]} == {
        "zap": "success", "http-headers": "success", "schemathesis": "success"}
    # 8 ZAP + 9 cabeçalhos - 6 iguais (unificados) + 2 Schemathesis
    assert audit["summary"]["total"] == 13
    assert audit["target_url"] == lab_url
    assert {e["operation"] for e in audit["authorization"]["explicit"]} == {"dast", "api_testing"}
    assert any("passivo" in item for item in audit["limitations"])

    saved = yaml.safe_load(auth_path.read_text(encoding="utf-8"))
    assert all(a["used_at"] for a in saved["explicit_approvals"])           # uso único gravado
    events = [json.loads(line)["event"] for line in (out / "audit-log.jsonl").read_text(encoding="utf-8").splitlines()]
    assert events.count("explicit_approval_used") == 2
    assert lab_url in (out / "report.md").read_text(encoding="utf-8")
    assert "evidence" not in (out / "raw" / "zap.json").read_text(encoding="utf-8")
    assert "command" not in json.loads((out / "raw" / "schemathesis.json").read_text(encoding="utf-8"))
    _no_secret(out)

    # Segunda execução com a mesma aprovação: bloqueada antes de rodar qualquer coisa
    with pytest.raises(AuthorizationError, match="já usada"):
        ra.run_audit(project, saved, operations=["dast"], output_dir=tmp_path / "rep2",
                     runner=lab_runner(lab_url, calls), target_url=lab_url, auth_path=auth_path)
    assert len(calls) == 3 and not (tmp_path / "rep2").exists()


def test_explicitas_nunca_rodam_por_padrao(web_auth, lab_url, tools_installed, tmp_path):
    project, auth = web_auth
    calls = []
    out = ra.run_audit(project, auth, output_dir=tmp_path, runner=lambda c, t: calls.append(c) or (0, ""),
                       target_url=lab_url)
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert [r["tool"] for r in audit["tool_results"]] == ["gitleaks"]
    assert audit["target_url"] is None
    assert not any(a.get("used_at") for a in auth["explicit_approvals"])
    assert any("Nenhum teste dinâmico" in item for item in audit["limitations"])


@pytest.mark.parametrize("url, msg", [(None, "--target-url"), ("http://127.0.0.1:1", "fora das aprovações")])
def test_bloqueios_nao_executam_nada(web_auth, tools_installed, tmp_path, url, msg):
    project, auth = web_auth
    calls = []
    with pytest.raises(AuthorizationError, match=msg):
        ra.run_audit(project, auth, operations=["dast"], output_dir=tmp_path / "rep",
                     runner=lambda c, t: calls.append(c) or (0, ""), target_url=url)
    assert calls == [] and not (tmp_path / "rep").exists()
    assert not any(a.get("used_at") for a in auth["explicit_approvals"])


def test_resolucao_do_openapi(web_auth, lab_url, tmp_path):
    project, _ = web_auth
    stack = {"evidence": {"openapi": ["api/openapi.yaml"]}}
    (project / "api").mkdir()
    (project / "api" / "openapi.yaml").write_text("openapi: 3.0.0", encoding="utf-8")
    assert ra._resolve_openapi({}, stack, project, lab_url) == str((project / "api" / "openapi.yaml").resolve())
    assert ra._resolve_openapi({"openapi": f"{lab_url}/openapi.json"}, {}, project, lab_url).endswith("/openapi.json")
    with pytest.raises(AuthorizationError, match="fora da URL"):
        ra._resolve_openapi({"openapi": "http://outro.com/openapi.json"}, {}, project, lab_url)
    with pytest.raises(AuthorizationError, match="dentro do projeto"):
        ra._resolve_openapi({"openapi": "../fora.yaml"}, {}, project, lab_url)
    with pytest.raises(AuthorizationError, match="informe 'openapi'"):
        ra._resolve_openapi({}, {}, project, lab_url)


def test_plano_mostra_operacoes_explicitas(web_auth):
    project, _ = web_auth
    plan = ra.build_plan(project)
    assert plan["explicit_operations"] == ["dast"]
    text = ra.format_plan(plan)
    assert "[aprovação explícita]" in text and "uso único" in text


# --------------------------------------------------------------------------- #
# Execução real (pula se a ferramenta não estiver instalada)
# --------------------------------------------------------------------------- #
def _installed(name):
    return check_tool(name, TOOLS[name])["installed"]


@pytest.mark.skipif(not _installed("zap"), reason="ZAP não instalado")
def test_zap_real_contra_o_laboratorio(web_auth, lab_url, tmp_path):
    project, auth = web_auth
    out = ra.run_audit(project, auth, operations=["dast"], output_dir=tmp_path, target_url=lab_url)
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert {r["tool"]: r["status"] for r in audit["tool_results"]} == {"zap": "success", "http-headers": "success"}
    assert any(f["tool"]["name"] == "zap" and f["tool"]["rule_id"] == "10202" for f in audit["findings"])
    assert {m for m, _ in LabHandler.requests_seen} == {"GET"}                 # modo passivo
    _no_secret(out)


@pytest.mark.skipif(not _installed("schemathesis"), reason="Schemathesis não instalado")
def test_schemathesis_real_so_leitura(web_auth, lab_url, tmp_path):
    project, auth = web_auth
    out = ra.run_audit(project, auth, operations=["api_testing"], output_dir=tmp_path, target_url=lab_url)
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert audit["tool_results"][0]["status"] == "success"
    assert "ST101" in {f["tool"]["rule_id"] for f in audit["findings"]}       # erro 500 proposital
    assert {m for m, _ in LabHandler.requests_seen} <= {"GET", "HEAD"}         # nada de POST/TRACE
    assert not (Path.cwd() / ".schemathesis").exists()                           # sem cache local
