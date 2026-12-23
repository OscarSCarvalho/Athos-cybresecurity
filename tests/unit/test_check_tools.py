import pytest

from scripts import check_tools


def test_ferramenta_ausente_mostra_dica(monkeypatch):
    monkeypatch.setattr(check_tools.shutil, "which", lambda b, path=None: None)
    env = {"is_windows": True, "is_wsl": False, "os": "Windows", "python": "3.12", "docker": False}
    cfg = {"binary": "gitleaks", "implemented": True, "license": "MIT",
           "install": {"windows": "winget install Gitleaks.Gitleaks", "linux": "x"}}
    r = check_tools.check_tool("gitleaks", cfg, env)
    assert r["installed"] is False
    assert r["install_hint"].startswith("winget")


def test_ferramenta_instalada_le_versao(monkeypatch):
    monkeypatch.setattr(check_tools.shutil, "which", lambda b, path=None: "/usr/bin/" + b)
    monkeypatch.setattr(check_tools, "get_version", lambda path, args: "8.30.0")
    r = check_tools.check_tool("gitleaks", {"binary": "gitleaks", "version_args": ["version"]})
    assert r["installed"] and r["version"] == "8.30.0" and r["install_hint"] is None


def test_binario_alternativo(monkeypatch):
    monkeypatch.setattr(check_tools.shutil, "which",
                        lambda b, path=None: "C:/zap/zap.bat" if b == "zap.bat" else None)
    monkeypatch.setattr(check_tools, "get_version", lambda path, args: "2.16.0")
    r = check_tools.check_tool("zap", {"binary": "zap.sh", "alt_binaries": ["zap.bat"]})
    assert r["path"] == "C:/zap/zap.bat"


def test_check_tools_lista_catalogo():
    report = check_tools.check_tools(only=["gitleaks", "semgrep"])
    assert [t["tool"] for t in report["tools"]] == ["gitleaks", "semgrep"]
    assert "is_wsl" in report["environment"]


def test_windows_procura_no_path_atualizado(monkeypatch):
    """Ferramenta instalada pelo winget nesta sessão: ainda fora do PATH do processo."""
    monkeypatch.setattr(check_tools.platform, "system", lambda: "Windows")
    monkeypatch.setattr(check_tools, "_fresh_windows_path", lambda: "C:/novo")
    monkeypatch.setattr(check_tools.shutil, "which",
                        lambda b, path=None: "C:/novo/trivy.exe" if path == "C:/novo" else None)
    assert check_tools.find_binary("trivy") == "C:/novo/trivy.exe"
    monkeypatch.setattr(check_tools.platform, "system", lambda: "Linux")
    assert check_tools.find_binary("trivy") is None


def test_ferramenta_embutida_sempre_instalada():
    r = check_tools.check_tool("http-headers", {"builtin": True, "binary": "python", "license": "MIT"})
    assert r["installed"] and r["path"] and r["version"]


def test_pasta_de_instalacao_e_versao_pelo_nome_do_arquivo(tmp_path, monkeypatch):
    """ZAP no Windows: zap.bat fora do PATH e versão lida do .jar (sem rodar o ZAP)."""
    (tmp_path / "zap.bat").write_text("")
    (tmp_path / "zap-2.17.1.jar").write_text("")
    monkeypatch.setattr(check_tools, "_fresh_windows_path", lambda: None)
    monkeypatch.setattr(check_tools, "get_version", lambda *a: pytest.fail("não deveria executar"))
    monkeypatch.setenv("PATHEXT", ".BAT;.EXE")
    cfg = {"binary": "zap.sh", "alt_binaries": ["zap.bat"], "version_file": "zap-*.jar",
           "search_paths": {"windows": [str(tmp_path)], "linux": [str(tmp_path)]}}
    env = {"is_windows": True, "is_wsl": False, "os": "Windows", "python": "3.13", "docker": False}
    r = check_tools.check_tool("zap", cfg, env)
    assert r["installed"] and r["version"] == "2.17.1"
