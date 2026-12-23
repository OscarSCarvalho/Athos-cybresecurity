"""Instalador guiado: os testes nunca instalam nada de verdade (runner simulado)."""
import json
import sys

import pytest

from scripts import install_tools as it

WIN = {"is_windows": True, "is_wsl": False, "os": "Windows", "python": "3.13", "docker": False}
LINUX = {"is_windows": False, "is_wsl": True, "os": "Linux", "python": "3.13", "docker": False}


def fake_check(installed: set):
    def check(name, cfg, env=None):
        ok = name in installed
        return {"tool": name, "installed": ok, "version": "1.0" if ok else None, "path": None,
                "install_hint": None if ok else f"instale {name} manualmente"}
    return check


def test_comando_por_sistema():
    cfg = {"install_cmd": {"windows": ["winget", "install", "--id", "X"], "linux": ["pip", "install", "x"]}}
    assert it.install_command(cfg, WIN) == ["winget", "install", "--id", "X"]
    assert it.install_command(cfg, LINUX) == [sys.executable, "-m", "pip", "install", "x"]
    assert it.install_command({"install": {"windows": "texto"}}, WIN) is None   # só manual


def test_plano_nao_instala_e_marca_ferramentas_sensiveis(monkeypatch):
    monkeypatch.setattr(it, "check_tool", fake_check({"gitleaks"}))
    plan = it.build_install_plan(env=WIN)
    names = [p["tool"] for p in plan]
    assert "gitleaks" in names and "osv-scanner" in names
    assert "jadx" not in names                          # sem adaptador: só com --all
    text = it.format_install_plan(plan)
    assert "nada foi instalado" in text and "--yes" in text

    full = {p["tool"]: p for p in it.build_install_plan(include_future=True, env=WIN)}
    assert full["jadx"]["sensitive"] is True             # mobile_reversing exige aprovação explícita
    assert full["prowler"]["sensitive"] is True          # cloud_audit exige aprovação explícita
    assert "instalar NÃO autoriza executar" in it.format_install_plan(list(full.values()))


def test_ferramenta_desconhecida():
    with pytest.raises(ValueError, match="xpto"):
        it.build_install_plan(["xpto"], env=WIN)


def test_install_exige_nomes():
    with pytest.raises(ValueError, match="--tools"):
        it.install([], runner=lambda c, t: pytest.fail("não deveria executar"))


def test_install_executa_so_o_que_falta_e_registra(monkeypatch, tmp_path):
    installed = {"gitleaks"}
    monkeypatch.setattr(it, "check_tool", lambda n, c, e=None: fake_check(installed)(n, c, e))
    calls = []

    def runner(cmd, timeout):
        calls.append(cmd)
        installed.add("trivy" if "AquaSecurity.Trivy" in cmd else "?")
        return 0, ""

    log = tmp_path / "install-log.jsonl"
    results = it.install(["gitleaks", "trivy", "semgrep"], runner=runner, log_path=log, env=WIN)
    status = {r["tool"]: r["status"] for r in results}
    assert status == {"gitleaks": "already_installed", "trivy": "installed", "semgrep": "manual"}
    assert len(calls) == 1 and calls[0][:2] == ["winget", "install"]
    events = [json.loads(line)["event"] for line in log.read_text(encoding="utf-8").splitlines()]
    assert events == ["install_manual", "install_started", "install_finished"]   # ordem do catálogo


def test_falha_de_instalacao_e_mascarada(monkeypatch, tmp_path):
    monkeypatch.setattr(it, "check_tool", fake_check(set()))
    secret = "Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG"
    results = it.install(["trivy"], runner=lambda c, t: (1, f"erro token={secret}"),
                         log_path=tmp_path / "log.jsonl", env=WIN)
    assert results[0]["status"] == "failed"
    assert secret not in json.dumps(results)
    assert secret not in (tmp_path / "log.jsonl").read_text(encoding="utf-8")


def test_cli(monkeypatch, capsys):
    monkeypatch.setattr(it, "check_tool", fake_check(set()))
    assert it.main([]) == 0
    assert "nada foi instalado" in capsys.readouterr().out
    assert it.main(["--yes"]) == 2                     # --yes sem --tools é recusado
    assert it.main(["--tools", "xpto"]) == 2
