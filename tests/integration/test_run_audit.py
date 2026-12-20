"""Fluxo completo com saídas reais de Gitleaks/Semgrep gravadas como fixtures (sem rede)."""
import json
import shutil

import pytest

from conftest import load_raw
from scripts import run_audit as ra
from scripts.authorization import AuthorizationError

SECRET = "Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG"


@pytest.fixture
def tools_installed(monkeypatch):
    def fake_check(name, cfg, env=None):
        return {"tool": name, "installed": True, "path": f"/usr/bin/{name}", "version": "test",
                "implemented": True, "install_hint": None}
    monkeypatch.setattr(ra, "check_tool", fake_check)


def make_runner(target, calls):
    """Simula a ferramenta gravando a saída bruta real no caminho pedido."""
    def runner(cmd, timeout):
        calls.append(cmd)
        tool = cmd[0].rsplit("/", 1)[-1]
        flag = "--report-path" if tool == "gitleaks" else "--output"
        raw_path = cmd[cmd.index(flag) + 1]
        name = "gitleaks_report.json" if tool == "gitleaks" else "semgrep_report.json"
        with open(raw_path, "w", encoding="utf-8") as fh:
            json.dump(load_raw(name, target), fh)
        return 0, ""
    return runner


def test_auditoria_completa(vulnerable_app, valid_auth, tools_installed, tmp_path):
    calls = []
    out = ra.run_audit(vulnerable_app, valid_auth, output_dir=tmp_path / "reports",
                       runner=make_runner(vulnerable_app, calls))
    assert len(calls) == 2
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert audit["summary"]["total"] == 3
    assert {r["status"] for r in audit["tool_results"]} == {"success"}
    assert audit["authorization"]["approved_by"] == "Responsável de Teste"

    report = (out / "report.md").read_text(encoding="utf-8")
    assert "não** é uma certificação" in report
    assert "ATH-GL-" in report and "ATH-SG-" in report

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
    assert plan["operations_to_approve"] == ["sast", "secrets_scan"]
    assert "Nada será executado" in ra.format_plan(plan)


def test_cli_bloqueado_retorna_2(vulnerable_app, tmp_path, capsys):
    auth = tmp_path / "auth.yaml"
    auth.write_text("authorized: false\n", encoding="utf-8")
    code = ra.main(["run", str(vulnerable_app), "--authorization", str(auth), "--output-dir", str(tmp_path)])
    assert code == 2
    assert "BLOQUEADO" in capsys.readouterr().err


@pytest.mark.skipif(not (shutil.which("gitleaks") and shutil.which("semgrep")),
                    reason="Gitleaks e Semgrep não instalados")
def test_execucao_real_das_ferramentas(vulnerable_app, valid_auth, tmp_path, monkeypatch):
    """Roda Gitleaks e Semgrep de verdade, com regras locais (offline)."""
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
    for file in out.rglob("*"):
        if file.is_file():
            assert SECRET not in file.read_text(encoding="utf-8"), file
