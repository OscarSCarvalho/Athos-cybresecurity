"""Instalação guiada das ferramentas do catálogo (modo Guided).

Por padrão NÃO instala nada: mostra o que falta e o comando que seria usado.
Só instala com --yes E com as ferramentas nomeadas em --tools (nunca "tudo de uma vez").
O Claude só usa --yes depois que o usuário aprovar a instalação no chat.

Uso:
    python scripts/install_tools.py                              # plano (ferramentas implementadas)
    python scripts/install_tools.py --all                        # inclui fases futuras
    python scripts/install_tools.py --tools osv-scanner,trivy    # plano só dessas
    python scripts/install_tools.py --tools osv-scanner,trivy --yes   # instala
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.check_tools import check_tool, environment_info  # noqa: E402
from scripts.common import ENGINE_ROOT, AuditLogger, load_config, redact  # noqa: E402

INSTALL_TIMEOUT = 900

# Assinatura: (comando, timeout) -> (exit_code, stderr)
Runner = Callable[[list[str], int], tuple[int, str]]


def default_runner(cmd: list[str], timeout: int) -> tuple[int, str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    return proc.returncode, (proc.stderr or "") + (proc.stdout or "")[-500:]


def install_command(cfg: dict, env: dict) -> list[str] | None:
    """Comando estruturado (lista, sem shell) para o sistema atual, ou None se for manual."""
    cmd = (cfg.get("install_cmd") or {}).get("windows" if env["is_windows"] else "linux")
    if not cmd:
        return None
    cmd = [str(part) for part in cmd]
    if cmd[0] == "pip":
        cmd = [sys.executable, "-m", "pip", *cmd[1:]]
    return cmd


def build_install_plan(names: list[str] | None = None, include_future: bool = False,
                       env: dict | None = None) -> list[dict]:
    env = env or environment_info()
    tools = load_config("tools")["tools"]
    approvals = {op: cfg["approval"] for op, cfg in load_config("policies")["operations"].items()}
    unknown = sorted(set(names or []) - set(tools))
    if unknown:
        raise ValueError(f"Ferramenta fora do catálogo: {', '.join(unknown)}")
    plan = []
    for name, cfg in tools.items():
        if names and name not in names:
            continue
        if not names and not include_future and not cfg.get("implemented"):
            continue
        status = check_tool(name, cfg, env)
        plan.append({
            "tool": name,
            "installed": status["installed"],
            "version": status["version"],
            "command": install_command(cfg, env),
            "hint": status["install_hint"],
            "implemented": bool(cfg.get("implemented")),
            "sensitive": approvals.get(cfg["operation"]) in ("explicit", "specific"),
        })
    return plan


def format_install_plan(plan: list[dict]) -> str:
    lines = ["Plano de instalação (nada foi instalado):"]
    for item in plan:
        if item["installed"]:
            lines.append(f"  OK  {item['tool']:<13} já instalada ({item['version'] or '?'})")
            continue
        how = " ".join(item["command"]) if item["command"] else f"manual: {item['hint']}"
        future = "" if item["implemented"] else " [sem adaptador]"
        lines.append(f"  --  {item['tool']:<13} {how}{future}")
        if item["sensitive"]:
            lines.append("      atenção: instalar NÃO autoriza executar; o uso exige aprovação explícita.")
    pending = [i["tool"] for i in plan if not i["installed"] and i["command"]]
    if pending:
        lines += ["", "Para instalar, com aprovação do responsável:",
                  f"  python scripts/install_tools.py --tools {','.join(pending)} --yes"]
    return "\n".join(lines)


def install(names: list[str], runner: Runner = default_runner, log_path: Path | None = None,
            env: dict | None = None) -> list[dict]:
    """Instala as ferramentas nomeadas que faltam. Cada passo vai para o log de instalação."""
    if not names:
        raise ValueError("Informe as ferramentas com --tools; o instalador nunca instala tudo de uma vez.")
    env = env or environment_info()
    tools = load_config("tools")["tools"]
    log = AuditLogger(log_path or ENGINE_ROOT / load_config("settings")["paths"]["reports_dir"] / "install-log.jsonl")
    results = []
    for item in build_install_plan(names, env=env):
        name = item["tool"]
        if item["installed"]:
            results.append({"tool": name, "status": "already_installed", "version": item["version"]})
            continue
        if not item["command"]:
            results.append({"tool": name, "status": "manual", "hint": item["hint"]})
            log.log("install_manual", tool=name)
            continue
        log.log("install_started", tool=name, command=" ".join(item["command"]))
        try:
            code, output = runner(item["command"], INSTALL_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired) as exc:
            code, output = -1, str(exc)
        after = check_tool(name, tools[name], env)
        status = "installed" if after["installed"] else "failed"
        error = None if after["installed"] else (redact(output.strip())[-300:] or f"código de saída {code}")
        log.log("install_finished", tool=name, status=status, exit_code=code, error=error or "")
        results.append({"tool": name, "status": status, "version": after["version"], "error": error})
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Instalação guiada das ferramentas do Athos")
    parser.add_argument("--tools", help="lista separada por vírgula (obrigatória com --yes)")
    parser.add_argument("--all", action="store_true", help="inclui ferramentas de fases futuras no plano")
    parser.add_argument("--yes", action="store_true", help="instala de fato (somente após aprovação)")
    args = parser.parse_args(argv)
    names = [n.strip() for n in args.tools.split(",") if n.strip()] if args.tools else None

    try:
        if not args.yes:
            print(format_install_plan(build_install_plan(names, args.all)))
            return 0
        results = install(names or [])
    except ValueError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 2

    for r in results:
        extra = r.get("version") or r.get("hint") or r.get("error") or ""
        print(f"  {r['tool']:<13} {r['status']:<18} {extra}")
    if any(r["status"] == "installed" for r in results) and environment_info()["is_windows"]:
        print("\nDica: reabra o terminal (ou o Claude Code) para o PATH novo valer em todos os programas.")
    return 1 if any(r["status"] == "failed" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
