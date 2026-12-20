from scripts import check_tools


def test_ferramenta_ausente_mostra_dica(monkeypatch):
    monkeypatch.setattr(check_tools.shutil, "which", lambda b: None)
    env = {"is_windows": True, "is_wsl": False, "os": "Windows", "python": "3.12", "docker": False}
    cfg = {"binary": "gitleaks", "implemented": True, "license": "MIT",
           "install": {"windows": "winget install Gitleaks.Gitleaks", "linux": "x"}}
    r = check_tools.check_tool("gitleaks", cfg, env)
    assert r["installed"] is False
    assert r["install_hint"].startswith("winget")


def test_ferramenta_instalada_le_versao(monkeypatch):
    monkeypatch.setattr(check_tools.shutil, "which", lambda b: "/usr/bin/" + b)
    monkeypatch.setattr(check_tools, "get_version", lambda path, args: "8.30.0")
    r = check_tools.check_tool("gitleaks", {"binary": "gitleaks", "version_args": ["version"]})
    assert r["installed"] and r["version"] == "8.30.0" and r["install_hint"] is None


def test_binario_alternativo(monkeypatch):
    monkeypatch.setattr(check_tools.shutil, "which", lambda b: "C:/zap/zap.bat" if b == "zap.bat" else None)
    monkeypatch.setattr(check_tools, "get_version", lambda path, args: "2.16.0")
    r = check_tools.check_tool("zap", {"binary": "zap.sh", "alt_binaries": ["zap.bat"]})
    assert r["path"] == "C:/zap/zap.bat"


def test_check_tools_lista_catalogo():
    report = check_tools.check_tools(only=["gitleaks", "semgrep"])
    assert [t["tool"] for t in report["tools"]] == ["gitleaks", "semgrep"]
    assert "is_wsl" in report["environment"]
