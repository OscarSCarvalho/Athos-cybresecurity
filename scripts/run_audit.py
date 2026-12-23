"""Orquestrador da auditoria no modo Guided.

Dois comandos:

    plan  -> automático: detecta a stack, verifica ferramentas e monta o plano para aprovação.
    run   -> executa SOMENTE as operações cobertas por config/authorization.yaml.

Uso:
    python scripts/run_audit.py plan <pasta-do-projeto>
    python scripts/run_audit.py run  <pasta-do-projeto> [--operations sast,secrets_scan]
                                     [--authorization caminho.yaml] [--output-dir reports]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.authorization import AuthorizationError, check_operation, load_authorization  # noqa: E402
from scripts.check_tools import check_tool, environment_info, tool_env  # noqa: E402
from scripts.common import (ENGINE_ROOT, AuditLogger, load_config, redact, utc_now,  # noqa: E402
                            validate, write_json)
from scripts.detect_stack import detect_stack, recommend_tools  # noqa: E402
from scripts.export_sarif import to_sarif  # noqa: E402
from scripts.generate_report import render  # noqa: E402
from scripts.normalize_results import dedupe, get_adapter, sort_findings, summarize  # noqa: E402

BASE_LIMITATIONS = [
    "Auditoria automatizada e parcial: cobre apenas as operações listadas no escopo.",
    "Nenhum teste dinâmico (DAST/API), mobile, de infraestrutura/containers ou de cloud foi executado nesta fase.",
]
# Limitações acrescentadas conforme as ferramentas que rodaram
TOOL_LIMITATIONS = {
    "semgrep": "Semgrep CE tem cobertura limitada em fluxos entre arquivos e funções.",
    "bandit": "Bandit analisa só código Python, arquivo a arquivo, sem fluxo entre módulos.",
    "gitleaks": "Gitleaks em modo 'dir' analisa apenas os arquivos atuais, não o histórico do git.",
    "osv-scanner": ("OSV-Scanner depende dos manifestos/lockfiles do projeto e do banco OSV.dev (internet); "
                    "sem lockfile, versões e dependências indiretas podem ficar de fora."),
    "trivy": ("Trivy analisou só dependências (sem imagens de container nem IaC); sem lockfile, "
              "dependências indiretas podem ficar de fora."),
}

# Assinatura: (comando, timeout) -> (exit_code, stderr)
Runner = Callable[[list[str], int], tuple[int, str]]


def default_runner(cmd: list[str], timeout: int) -> tuple[int, str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False,
                          env=tool_env())
    return proc.returncode, proc.stderr or ""


def _slug(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]+", "-", text).strip("-").lower()[:40] or "projeto"


# --------------------------------------------------------------------------- #
def build_plan(target: Path) -> dict:
    stack = detect_stack(target)
    recs = recommend_tools(stack)
    tools_cfg = load_config("tools")["tools"]
    env = environment_info()
    for r in recs:
        status = check_tool(r["tool"], tools_cfg[r["tool"]], env)
        r["installed"], r["version"] = status["installed"], status["version"]
        r["install_hint"] = status["install_hint"]
    runnable = sorted({r["operation"] for r in recs if r["implemented"] and r["approval"] == "initial"})
    return {"stack": stack, "recommended_tools": recs, "operations_to_approve": runnable,
            "environment": env}


def format_plan(plan: dict) -> str:
    from scripts.detect_stack import format_stack

    lines = [format_stack(plan["stack"]), "", "Plano de auditoria proposto:"]
    for r in plan["recommended_tools"]:
        if r["implemented"]:
            state = "pronta" if r["installed"] else f"NÃO INSTALADA ({r['install_hint']})"
            lines.append(f"  [executável agora] {r['tool']} -> {r['operation']} ({state})")
    future = [r["tool"] for r in plan["recommended_tools"] if not r["implemented"]]
    if future:
        lines.append(f"  [fases futuras]    {', '.join(future)}")
    ops = ", ".join(plan["operations_to_approve"]) or "nenhuma"
    lines += ["", f"Operações que precisam da sua autorização inicial: {ops}",
              "Nada será executado antes da aprovação registrada em config/authorization.yaml."]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
def run_audit(target: Path, auth: dict, operations: list[str] | None = None,
              output_dir: Path | None = None, runner: Runner = default_runner) -> Path:
    """Executa a auditoria autorizada e devolve a pasta com findings.json e report.md."""
    target = Path(target).resolve()
    settings = load_config("settings")
    tools_cfg = load_config("tools")["tools"]
    severity_cfg = load_config("severity")
    policies = load_config("policies")

    stack = detect_stack(target, settings)
    implemented = {name: cfg for name, cfg in tools_cfg.items() if cfg.get("implemented")}
    selected = recommend_tools(stack, {"tools": implemented}, policies)
    if operations:
        unknown = set(operations) - {cfg["operation"] for cfg in implemented.values()}
        if unknown:
            raise AuthorizationError(f"Operações sem implementação nesta fase: {', '.join(sorted(unknown))}")
        selected = [s for s in selected if s["operation"] in operations]

    # Guided: valida TODAS as operações antes de executar qualquer uma.
    for s in selected:
        try:
            check_operation(s["operation"], target, auth, policies)
        except AuthorizationError as exc:
            hint = "" if operations else " Para rodar só parte do plano, use --operations."
            raise AuthorizationError(f"{exc}{hint}") from None

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    audit_id = f"{stamp}-{_slug(target.name)}"
    out_dir = (output_dir or ENGINE_ROOT / settings["paths"]["reports_dir"]) / audit_id
    raw_dir = out_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    log = AuditLogger(out_dir / "audit-log.jsonl")
    log.log("audit_started", target=str(target), approved_by=auth.get("approved_by"),
            operations=[s["operation"] for s in selected])
    log.log("detect_stack", tags=stack["tags"], files_scanned=stack["files_scanned"])

    timeout = int(settings.get("scan", {}).get("tool_timeout_seconds", 900))
    env = environment_info()
    tool_results, findings = [], []

    for s in selected:
        name, cfg = s["tool"], tools_cfg[s["tool"]]
        status = check_tool(name, cfg, env)
        started = utc_now()
        result = {"tool": name, "version": status["version"], "operation": s["operation"],
                  "command": [], "status": "not_installed", "exit_code": None, "raw_output": None,
                  "findings_count": 0, "error": None, "started_at": started, "finished_at": started}
        if not status["installed"]:
            result["error"] = f"Não instalada. {status['install_hint']}"
            log.log("tool_not_installed", tool=name)
            tool_results.append(result)
            continue

        adapter = get_adapter(name, {"tools": tools_cfg})
        raw_path = raw_dir / f"{name}.json"
        cmd = adapter.build_command(status["path"], target, raw_path, settings)
        result["command"] = [Path(cmd[0]).name, *cmd[1:]]
        log.log("tool_started", tool=name, command=" ".join(result["command"]))
        try:
            code, stderr = runner(cmd, timeout)
            result["exit_code"] = code
            raw = json.loads(raw_path.read_text(encoding="utf-8") or "null") if raw_path.exists() else None
            if raw is None and code not in getattr(adapter, "OK_EXIT_CODES", {0}):
                raise RuntimeError(stderr.strip()[-500:] or f"código de saída {code}")
            if hasattr(adapter, "sanitize_raw") and raw is not None:
                raw = adapter.sanitize_raw(raw)
                write_json(raw_path, raw)
            items = adapter.normalize(raw, target, severity_cfg, status["version"])
            for item in items:
                validate(item, "finding")
            findings.extend(items)
            result.update(status="success", findings_count=len(items),
                          raw_output=raw_path.relative_to(out_dir).as_posix() if raw_path.exists() else None)
        except subprocess.TimeoutExpired:
            result.update(status="failed", error=f"Tempo limite de {timeout}s excedido.")
        except Exception as exc:  # noqa: BLE001 - erro de ferramenta não derruba a auditoria
            result.update(status="failed", error=redact(str(exc))[:500])
        result["finished_at"] = utc_now()
        log.log("tool_finished", tool=name, status=result["status"], findings=result["findings_count"],
                error=result["error"] or "")
        tool_results.append(result)

    findings = sort_findings(dedupe(findings))
    audit = {
        "audit_id": audit_id,
        "engine_version": settings["engine"]["version"],
        "target": str(target),
        "created_at": utc_now(),
        "authorization": {
            "approved_by": str(auth.get("approved_by", "")),
            "approved_at": str(auth.get("approved_at", "")),
            "environment": str(auth.get("environment", "local")),
            "operations": [s["operation"] for s in selected],
        },
        "stack": stack,
        "tool_results": tool_results,
        "findings": findings,
        "summary": summarize(findings),
        "limitations": BASE_LIMITATIONS + [TOOL_LIMITATIONS[r["tool"]] for r in tool_results
                                           if r["status"] == "success" and r["tool"] in TOOL_LIMITATIONS],
    }
    validate(audit, "audit")
    write_json(out_dir / "findings.json", audit)
    write_json(out_dir / "findings.sarif", to_sarif(audit))
    (out_dir / "report.md").write_text(render(audit), encoding="utf-8")
    log.log("audit_finished", total_findings=audit["summary"]["total"])
    return out_dir


# --------------------------------------------------------------------------- #
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Orquestrador de auditoria do Athos (modo Guided)")
    sub = parser.add_subparsers(dest="command", required=True)
    p_plan = sub.add_parser("plan", help="detecta a stack e propõe o plano (automático)")
    p_plan.add_argument("target", type=Path)
    p_plan.add_argument("--json", action="store_true")
    p_run = sub.add_parser("run", help="executa o escopo autorizado")
    p_run.add_argument("target", type=Path)
    p_run.add_argument("--operations", help="ex.: sast,secrets_scan (padrão: todas autorizadas e pertinentes)")
    p_run.add_argument("--authorization", type=Path, default=ENGINE_ROOT / "config" / "authorization.yaml")
    p_run.add_argument("--output-dir", type=Path)
    args = parser.parse_args(argv)

    if args.command == "plan":
        plan = build_plan(args.target)
        print(json.dumps(plan, indent=2, ensure_ascii=False) if args.json else format_plan(plan))
        return 0

    try:
        auth = load_authorization(args.authorization)
        ops = [o.strip() for o in args.operations.split(",")] if args.operations else None
        out_dir = run_audit(args.target, auth, ops, args.output_dir)
    except AuthorizationError as exc:
        print(f"BLOQUEADO pelo modo Guided: {exc}", file=sys.stderr)
        return 2
    audit = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
    print(f"Auditoria concluída: {out_dir}")
    print(f"Achados: {audit['summary']['total']} " + json.dumps(audit["summary"]["by_severity"]))
    for r in audit["tool_results"]:
        print(f"  {r['tool']}: {r['status']}" + (f" ({r['error']})" if r["error"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
