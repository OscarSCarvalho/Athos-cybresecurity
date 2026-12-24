"""Semgrep em Docker (scripts/semgrep_scan.py) e limpeza da saída bruta, sem Docker nem rede."""
import json
import subprocess

import pytest

from conftest import FIXTURES, load_raw
from modules.code_security import semgrep_adapter as sg
from scripts import semgrep_scan as ss

SECRET = "Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG"
RULES = b"rules:\n  - id: x\n    languages: [python]\n    severity: ERROR\n    message: m\n    pattern: eval(...)\n"


def test_comando_docker_sem_rede_e_so_leitura(tmp_path):
    cmd = ss.build_docker_command("docker", tmp_path, tmp_path / "r", "/athos_rules/rules.yml",
                                  "semgrep/semgrep:1.189.0", "athos-semgrep-1")
    joined = " ".join(cmd)
    assert cmd[cmd.index("--network") + 1] == "none"
    assert f"{tmp_path.resolve()}:/src:ro" in cmd and f"{(tmp_path / 'r').resolve()}:/athos_rules:ro" in cmd
    assert "--label" in cmd and "athos=semgrep" in cmd
    assert cmd[cmd.index("--metrics") + 1] == "off" and "--disable-version-check" in cmd
    assert "SEMGREP_SEND_METRICS=off" in cmd
    for proibido in ("--pro", "login", "SEMGREP_APP_TOKEN", "ci"):
        assert proibido not in cmd, proibido
    assert joined.endswith("--quiet .")


def test_regras_do_registro_sao_baixadas_fora_do_container(tmp_path):
    pedidos = []

    def fetch(name):
        pedidos.append(name)
        return RULES
    rules_dir, inside, info = ss.prepare_rules("p/default", tmp_path, fetch)
    assert pedidos == ["p/default"]
    assert inside == "/athos_rules/rules.yml" and (rules_dir / "rules.yml").read_bytes() == RULES
    assert info["source"] == "registry" and info["rules"] == 1 and len(info["sha256"]) == 64


@pytest.mark.parametrize("config", ["p/../x", "--pro", "https://evil.example/r", "p/Default;rm", "p/"])
def test_nome_de_registro_invalido_nao_vira_url(tmp_path, config):
    with pytest.raises(ss.SemgrepError, match="não encontradas"):
        ss.prepare_rules(config, tmp_path, fetch=lambda n: pytest.fail("não deveria baixar"))


def test_regras_locais_arquivo_e_pasta(tmp_path):
    rules_dir, inside, info = ss.prepare_rules(str(FIXTURES / "semgrep_rules.yml"), tmp_path,
                                               fetch=lambda n: pytest.fail("não deveria baixar"))
    assert rules_dir == FIXTURES.resolve() and inside == "/athos_rules/semgrep_rules.yml"
    assert info["source"] == "local" and info["rules"] >= 2
    rules_dir, inside, _ = ss.prepare_rules(str(FIXTURES), tmp_path)
    assert inside == "/athos_rules"


def test_regras_invalidas(tmp_path):
    with pytest.raises(ss.SemgrepError, match="rules"):
        ss.prepare_rules("p/default", tmp_path, fetch=lambda n: b"<html>login</html>")


def test_pasta_inexistente_nao_chama_o_docker(tmp_path, monkeypatch):
    """O Docker criaria uma pasta vazia ao montar um caminho que não existe."""
    monkeypatch.setattr(ss.subprocess, "run", lambda *a, **k: pytest.fail("não deveria chamar o Docker"))
    with pytest.raises(ss.SemgrepError, match="Pasta não encontrada"):
        ss.scan(tmp_path / "nao-existe", tmp_path / "out.json")


def test_scan_tira_prefixo_e_registra_regras(tmp_path, monkeypatch):
    saida = {"version": "1.189.0", "errors": [], "paths": {"scanned": ["app.py"]},
             "results": [{"check_id": "athos_rules.python.eval", "path": "app.py",
                          "start": {"line": 1}, "end": {"line": 1}, "extra": {"severity": "ERROR"}}]}
    chamadas = []

    def fake_run(cmd, **kwargs):
        chamadas.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, json.dumps(saida) if "run" in cmd else "", "")
    monkeypatch.setattr(ss, "docker_image_present", lambda d, i: True)
    monkeypatch.setattr(ss.subprocess, "run", fake_run)
    ss.scan(tmp_path, tmp_path / "out.json", "p/default", fetch=lambda n: RULES)
    data = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert data["results"][0]["check_id"] == "python.eval"
    assert data["athos_rules"]["config"] == "p/default" and data["athos_rules"]["rules"] == 1
    assert chamadas[-1][:3] == ["docker", "rm", "-f"]              # container apagado no fim


def test_scan_sem_json_e_falha(tmp_path, monkeypatch):
    monkeypatch.setattr(ss, "docker_image_present", lambda d, i: True)
    monkeypatch.setattr(ss.subprocess, "run",
                        lambda cmd, **k: subprocess.CompletedProcess(cmd, 2, "", f"erro token={SECRET}"))
    with pytest.raises(ss.SemgrepError) as exc:
        ss.scan(tmp_path, tmp_path / "out.json", "p/default", fetch=lambda n: RULES)
    assert SECRET not in str(exc.value)


def test_sanitize_raw_remove_codigo(vulnerable_app):
    raw = load_raw("semgrep_report.json", vulnerable_app)
    raw["results"][0]["extra"]["lines"] = f'token = "{SECRET}"'
    raw["results"][0]["extra"]["metavars"] = {"$X": {"abstract_content": SECRET}}
    raw["results"][0]["extra"]["fix"] = f'token = os.environ["{SECRET}"]'
    raw["errors"] = [{"type": "x", "level": "warn", "message": f"token={SECRET}", "spans": [SECRET]}]
    raw["time"] = {"rules": []}
    clean = sg.sanitize_raw(raw)
    assert SECRET not in json.dumps(clean)
    assert "time" not in clean and len(clean["results"]) == len(raw["results"])
    assert sg.tool_version(clean) == raw["version"]


def test_build_command_chama_o_script(tmp_path):
    cmd = sg.build_command("docker", tmp_path, tmp_path / "raw.json", {"semgrep": {"config": "p/default"}})
    assert cmd[1].endswith("semgrep_scan.py")
    assert cmd[cmd.index("--config") + 1] == "p/default" and cmd[cmd.index("--docker") + 1] == "docker"
