"""Verifica quais ferramentas do catálogo estão instaladas e suas versões.

Operação "automatic": não instala nada, apenas procura os executáveis.

Uso:
    python scripts/check_tools.py [--json] [--only gitleaks,semgrep]
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common import load_config  # noqa: E402

_VERSION_RE = re.compile(r"v?(\d+\.\d+(?:\.\d+)?)")


def environment_info() -> dict:
    system = platform.system()
    release = platform.release().lower()
    return {
        "os": system,
        "is_windows": system == "Windows",
        "is_wsl": system == "Linux" and ("microsoft" in release or "wsl" in release),
        "python": platform.python_version(),
        "docker": shutil.which("docker") is not None,
    }


def tool_env() -> dict:
    """Ambiente para subprocessos: sem telemetria e sem checagem de versão online."""
    env = dict(os.environ)
    env.update({"SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"})
    return env


def get_version(binary_path: str, version_args: list[str], timeout: int = 30) -> str | None:
    try:
        proc = subprocess.run([binary_path, *version_args], capture_output=True, text=True,
                              timeout=timeout, check=False, env=tool_env())
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = _VERSION_RE.search((proc.stdout or "") + (proc.stderr or ""))
    return match.group(1) if match else None


def _fresh_windows_path() -> str | None:
    """PATH atual do registro do Windows. Ferramentas instaladas pelo winget durante a sessão
    só aparecem no PATH do processo depois de reabrir o terminal; assim elas já são achadas."""
    try:
        import winreg
    except ImportError:
        return None
    parts = []
    for root, key in ((winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
                      (winreg.HKEY_CURRENT_USER, "Environment")):
        try:
            with winreg.OpenKey(root, key) as handle:
                parts.append(os.path.expandvars(winreg.QueryValueEx(handle, "Path")[0]))
        except OSError:
            continue
    return os.pathsep.join(parts) or None


def find_binary(binary: str, extra_dirs: list[str] | None = None) -> str | None:
    """Procura no PATH, no PATH atualizado do Windows e em pastas de instalação conhecidas."""
    path = shutil.which(binary)
    if path is None and platform.system() == "Windows":
        fresh = _fresh_windows_path()
        if fresh:
            path = shutil.which(binary, path=fresh)
    if path is None and extra_dirs:
        path = shutil.which(binary, path=os.pathsep.join(os.path.expandvars(d) for d in extra_dirs))
    return path


def version_from_file(binary_path: str, pattern: str) -> str | None:
    """Versão lida do nome de um arquivo ao lado do binário (ex.: zap-2.17.1.jar), sem executá-lo."""
    names = sorted(p.name for p in Path(binary_path).parent.glob(pattern))
    match = _VERSION_RE.search(names[-1]) if names else None
    return match.group(1) if match else None


def docker_image_present(docker: str, image: str, timeout: int = 60) -> bool:
    """A imagem já foi baixada? (falso também quando o Docker não está rodando)"""
    try:
        proc = subprocess.run([docker, "image", "inspect", image], capture_output=True, text=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def install_hint(cfg: dict, env: dict) -> str:
    hints = cfg.get("install", {})
    key = "windows" if env["is_windows"] else "linux"
    return hints.get(key) or hints.get("docker") or next(iter(hints.values()), "")


def check_tool(name: str, cfg: dict, env: dict | None = None) -> dict:
    env = env or environment_info()
    if cfg.get("builtin"):   # ferramenta embutida no engine (roda com o Python atual)
        return {"tool": name, "installed": True, "via_docker": False, "path": sys.executable,
                "version": load_config("settings")["engine"]["version"], "implemented": True,
                "license": cfg.get("license"), "install_hint": None}
    path = None
    extra_dirs = (cfg.get("search_paths") or {}).get("windows" if env["is_windows"] else "linux")
    for binary in [cfg["binary"], *cfg.get("alt_binaries", [])]:
        path = find_binary(binary, extra_dirs)
        if path:
            break
    via_docker = bool(cfg.get("via_docker"))
    hint = None
    if path and via_docker and cfg.get("docker_image") and not docker_image_present(path, cfg["docker_image"]):
        path = None   # sem a imagem (ou com o Docker parado) a ferramenta não roda
        hint = f"Docker parado ou imagem ausente: docker pull {cfg['docker_image']}"
    if not path:
        version = None
    elif via_docker:
        version = "via Docker"
    elif cfg.get("version_file"):
        version = version_from_file(path, cfg["version_file"])
    else:
        version = get_version(path, cfg.get("version_args", ["--version"]))
    return {
        "tool": name,
        "installed": path is not None,
        "via_docker": via_docker,
        "path": path,
        "version": version,
        "implemented": bool(cfg.get("implemented")),
        "license": cfg.get("license"),
        "install_hint": None if path else (hint or install_hint(cfg, env)),
    }


def check_tools(only: list[str] | None = None) -> dict:
    env = environment_info()
    tools = load_config("tools").get("tools", {})
    results = [check_tool(n, c, env) for n, c in tools.items() if not only or n in only]
    return {"environment": env, "tools": results}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verificador de ferramentas do Athos")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--only", help="lista separada por vírgula")
    args = parser.parse_args(argv)
    report = check_tools(args.only.split(",") if args.only else None)

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    env = report["environment"]
    where = "WSL2" if env["is_wsl"] else env["os"]
    print(f"Ambiente: {where} | Python {env['python']} | Docker: {'sim' if env['docker'] else 'não'}\n")
    for t in report["tools"]:
        mark = "OK " if t["installed"] else "-- "
        fase = "" if t["implemented"] else " [sem adaptador]"
        version = t["version"] or ("?" if t["installed"] else "não instalada")
        print(f"{mark}{t['tool']:<13} {version:<14}{fase}")
        if t["install_hint"]:
            print(f"     instalar: {t['install_hint']}")
    if env["is_windows"]:
        print("\nDica: ferramentas sem suporte nativo no Windows (ex.: Semgrep) rodam melhor no WSL2.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
