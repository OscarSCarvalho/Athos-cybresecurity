"""Orquestrador da auditoria no modo Guided.

Dois comandos:

    plan  -> automático: detecta a stack, verifica ferramentas e monta o plano para aprovação.
    run   -> executa SOMENTE as operações cobertas por config/authorization.yaml.

Uso:
    python scripts/run_audit.py plan <pasta-do-projeto>
    python scripts/run_audit.py run  <pasta-do-projeto> [--operations sast,secrets_scan]
                                     [--authorization caminho.yaml] [--output-dir reports]
                                     [--target-url http://127.0.0.1:8080]
                                     [--target-file app/release.apk]
                                     [--cloud-profile athos-prowler]

Operações de aprovação "explicit" nunca rodam por padrão: só quando pedidas em --operations, com o
alvo (--target-url para dast/api_testing; --target-file para mobile_reversing; --cloud-profile para
cloud_audit) e uma aprovação de uso único em explicit_approvals.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.authorization import (AuthorizationError, check_explicit, check_explicit_cloud,  # noqa: E402
                                   check_explicit_file, check_operation, file_sha256, load_authorization, mark_explicit_used,
                                   resolve_target_file, url_in_scope)
from scripts.check_tools import check_tool, environment_info, tool_env  # noqa: E402
from scripts.common import (ENGINE_ROOT, AuditLogger, load_config, redact, relative_to,  # noqa: E402
                            is_test_path, slug, utc_now, validate, write_json)
from scripts.detect_stack import detect_stack, recommend_tools  # noqa: E402
from scripts.export_sarif import to_sarif  # noqa: E402
from scripts.correlate import correlate, summarize_groups  # noqa: E402
from scripts.generate_report import write_reports  # noqa: E402
from scripts.normalize_results import dedupe, get_adapter, sort_findings, summarize  # noqa: E402
from scripts.remediation import build_actions  # noqa: E402
from scripts import retest as retest_mod, triage as triage_mod  # noqa: E402

BASE_LIMITATIONS = [
    "Auditoria automatizada e parcial: cobre apenas as operações listadas no escopo.",
]
NO_CLOUD = ("Nenhuma conta de cloud nem cluster Kubernetes em execução foi auditado (no máximo os arquivos "
            "do projeto).")
NO_CLUSTER = "Nenhum cluster Kubernetes em execução foi auditado."
NO_DYNAMIC = "Nenhum teste dinâmico (DAST/API) foi executado: só análise do código e das dependências."
NO_MOBILE_PACKAGE = ("Nenhum pacote mobile (APK/IPA) foi analisado: no máximo a configuração do "
                     "código-fonte (manifestos) foi verificada.")
MOBILE_TAGS = {"android", "ios"}
NO_IAC = ("Os arquivos de infraestrutura do projeto (Docker, docker-compose, Terraform, Kubernetes) "
          "não foram analisados (operação iac_scan).")
INFRA_TAGS = {"docker", "docker_compose", "terraform", "kubernetes", "cloudformation", "helm"}
# Limitações acrescentadas conforme as ferramentas que rodaram
TOOL_LIMITATIONS = {
    "semgrep": "Semgrep CE tem cobertura limitada em fluxos entre arquivos e funções.",
    "bandit": "Bandit analisa só código Python, arquivo a arquivo, sem fluxo entre módulos.",
    "gitleaks": "Gitleaks em modo 'dir' analisa apenas os arquivos atuais, não o histórico do git.",
    "osv-scanner": ("OSV-Scanner depende dos manifestos/lockfiles do projeto e do banco OSV.dev (internet); "
                    "sem lockfile, versões e dependências indiretas podem ficar de fora."),
    "trivy": ("Trivy analisou só dependências (sem imagens de container); sem lockfile, "
              "dependências indiretas podem ficar de fora."),
    "trivy-config": ("Trivy config, Checkov e Kubescape analisam os arquivos como estão escritos: variáveis, "
                     "módulos remotos e valores definidos só na hora do deploy podem mudar o resultado."),
    "checkov": ("Checkov rodou sem rede e sem a plataforma paga: não informa severidade (regras fora do "
                "catálogo do Athos ficaram Low) e não analisa docker-compose."),
    "kubescape": ("Kubescape analisou só os manifestos do projeto, não um cluster rodando (RBAC, rede e "
                  "nós reais não foram verificados)."),
    "compose-config": ("A verificação de docker-compose olhou privilégios, rede, socket do Docker, portas de "
                       "bancos, senhas escritas no arquivo e versões de imagem; não lê arquivos .env."),
    "zap": ("ZAP rodou só em modo passivo (spider + análise das respostas), sem ataques e sem login: "
            "páginas atrás de autenticação e falhas que exigem teste ativo não foram cobertas."),
    "http-headers": ("A verificação de cabeçalhos olhou só a URL aprovada; TLS (versões e cifras) "
                     "não foi testado."),
    "schemathesis": ("Schemathesis testou a API sem autenticação e, salvo allow_write_methods, só com "
                     "GET/HEAD: operações de escrita não foram exercitadas."),
    "mobile-config": ("A verificação de manifestos leu AndroidManifest.xml, Network Security Config, "
                      "build.gradle e Info.plist do código-fonte, não o manifesto final mesclado pelo build."),
    "prowler": ("Prowler só leu configurações (permissões SecurityAudit e ViewOnlyAccess), sem corrigir "
                "nada e sem testar ataques; ele não vê dados dentro dos serviços, recursos de outras contas "
                "nem o que acontece dentro de servidores e containers."),
    "mobsf": ("MobSF fez só análise estática do pacote, sem rede e sem executar o app (sem análise "
              "dinâmica nem Frida): falhas de tempo de execução não foram cobertas e a decompilação de "
              "apps ofuscados pode ser incompleta."),
}

# Assinatura: (comando, timeout) -> (exit_code, stderr)
Runner = Callable[[list[str], int], tuple[int, str]]


def default_runner(cmd: list[str], timeout: int) -> tuple[int, str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False,
                          env=tool_env())
    return proc.returncode, proc.stderr or ""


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
    explicit = sorted({r["operation"] for r in recs if r["implemented"] and r["approval"] == "explicit"})
    evidence = stack.get("evidence") or {}
    packages = sorted(set(evidence.get("android_package", []) + evidence.get("ios_package", [])))
    mobile_packages = [{"file": rel, "sha256": file_sha256(Path(target) / rel)} for rel in packages]
    return {"stack": stack, "recommended_tools": recs, "operations_to_approve": runnable,
            "explicit_operations": explicit, "mobile_packages": mobile_packages, "environment": env}


def format_plan(plan: dict) -> str:
    from scripts.detect_stack import format_stack

    lines = [format_stack(plan["stack"]), "", "Plano de auditoria proposto:"]
    for r in plan["recommended_tools"]:
        if r["implemented"]:
            state = "pronta" if r["installed"] else f"NÃO INSTALADA ({r['install_hint']})"
            label = "[executável agora]" if r["approval"] == "initial" else "[aprovação explícita]"
            lines.append(f"  {label:<22}{r['tool']} -> {r['operation']} ({state})")
    future = [r["tool"] for r in plan["recommended_tools"] if not r["implemented"]]
    if future:
        lines.append(f"  [sem adaptador]    {', '.join(future)}")
    ops = ", ".join(plan["operations_to_approve"]) or "nenhuma"
    lines += ["", f"Operações que precisam da sua autorização inicial: {ops}",
              "Nada será executado antes da aprovação registrada em config/authorization.yaml."]
    explicit = plan.get("explicit_operations") or []
    dynamic = [op for op in explicit if op not in ("mobile_reversing", "cloud_audit")]
    if dynamic:
        lines += [f"Testes dinâmicos possíveis ({', '.join(dynamic)}): só com URL do alvo "
                  "e aprovação explícita de uso único, pedida a cada execução."]
    if "cloud_audit" in explicit:
        lines.append("Auditoria de conta cloud (cloud_audit, Prowler): sugerida porque o projeto usa cloud, "
                     "mas audita uma conta REAL (perfil + número da conta), não os arquivos do projeto. "
                     "Só com aprovação explícita de uso único; ignore se não houver conta a auditar.")
    if "mobile_reversing" in explicit:
        lines.append("Análise de pacote mobile (mobile_reversing, MobSF): só com o arquivo APK/IPA e "
                     "aprovação explícita de uso único (caminho + SHA-256).")
        for pkg in plan.get("mobile_packages") or []:
            lines.append(f"  pacote encontrado: {pkg['file']}  sha256={pkg['sha256']}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
def _select(stack: dict, implemented: dict, policies: dict, operations: list[str] | None) -> list[dict]:
    """Iniciais: pertinentes à stack e autorizadas. Explícitas: só quando pedidas em `operations`."""
    recs = recommend_tools(stack, {"tools": implemented}, policies)
    selected = [r for r in recs if r["approval"] == "initial"]
    if not operations:
        return selected
    unknown = set(operations) - {cfg["operation"] for cfg in implemented.values()}
    if unknown:
        raise AuthorizationError(f"Operações sem implementação nesta fase: {', '.join(sorted(unknown))}")
    selected = [s for s in selected if s["operation"] in operations]
    for name, cfg in implemented.items():
        op = cfg["operation"]
        if op in operations and policies["operations"][op]["approval"] == "explicit":
            selected.append({"tool": name, "category": cfg["category"], "operation": op,
                             "approval": "explicit", "implemented": True, "reason": "pedida explicitamente"})
    return selected


def _resolve_openapi(approval: dict, stack: dict, target: Path, target_url: str) -> str:
    """Contrato OpenAPI do teste de API: o da aprovação (URL no escopo ou arquivo do projeto)
    ou o primeiro encontrado pelo detect_stack."""
    location = str(approval.get("openapi") or "").strip()
    if not location:
        found = (stack.get("evidence") or {}).get("openapi") or []
        if not found:
            raise AuthorizationError("api_testing precisa do contrato OpenAPI: informe 'openapi' na aprovação.")
        location = found[0]
    if location.startswith(("http://", "https://")):
        if not url_in_scope(location, target_url):
            raise AuthorizationError(f"OpenAPI {location} fora da URL aprovada.")
        return location
    path = (target / location).resolve()
    if not path.is_file() or target.resolve() not in path.parents:
        raise AuthorizationError(f"Arquivo OpenAPI não encontrado dentro do projeto: {location}")
    return str(path)


def _cloud_scope(entry: dict) -> dict:
    return {"provider": str(entry.get("provider")), "profile": str(entry.get("profile")),
            "account_id": str(entry.get("account_id")), "regions": list(entry.get("regions") or []),
            "services": list(entry.get("services") or [])}


def _cloud_limitation(cloud: dict) -> str:
    return (f"Na conta cloud, só as regiões {', '.join(cloud['regions'])} e os serviços "
            f"{', '.join(cloud['services'])} foram verificados (o IAM é global); outras regiões e serviços "
            "ficaram de fora.")


def run_audit(target: Path, auth: dict, operations: list[str] | None = None,
              output_dir: Path | None = None, runner: Runner = default_runner,
              target_url: str | None = None, auth_path: Path | None = None,
              target_file: str | Path | None = None, cloud_profile: str | None = None,
              cloud_account_of: Callable[[str], str] | None = None,
              baseline: Path | None = None, triage_path: Path | None = None) -> Path:
    """Executa a auditoria autorizada e devolve a pasta com findings.json e report.md.

    `auth_path` é o arquivo de autorização: nele a aprovação explícita usada é marcada (used_at).
    `target_file` é o pacote (APK/IPA) da operação mobile_reversing, relativo ao projeto ou absoluto.
    `cloud_profile` é o perfil da AWS CLI da operação cloud_audit; antes de rodar, o engine confirma
    (`cloud_account_of`, padrão: aws sts get-caller-identity) que ele aponta para a conta aprovada.
    `baseline` é o findings.json (ou a pasta) de uma auditoria anterior do projeto: gera o reteste.
    `triage_path` é o arquivo de triagem (padrão: <reports>/triage/<projeto>.yaml).
    """
    target = Path(target).resolve()
    settings = load_config("settings")
    tools_cfg = load_config("tools")["tools"]
    severity_cfg = load_config("severity")
    policies = load_config("policies")

    stack = detect_stack(target, settings)
    implemented = {name: cfg for name, cfg in tools_cfg.items() if cfg.get("implemented")}
    selected = _select(stack, implemented, policies, operations)

    # Guided: valida TODAS as operações antes de executar qualquer uma.
    approvals: dict[str, dict] = {}
    for s in selected:
        try:
            if s["approval"] == "explicit":
                op = s["operation"]
                kind = policies["operations"][op].get("target", "url")
                if op in approvals:
                    pass
                elif kind == "file":
                    approvals[op] = check_explicit_file(op, target, target_file, auth, policies)
                elif kind == "cloud":
                    extra = {"account_of": cloud_account_of} if cloud_account_of else {}
                    approvals[op] = check_explicit_cloud(op, target, cloud_profile, auth, policies, **extra)
                else:
                    approvals[op] = check_explicit(op, target, target_url, auth, policies)
            else:
                check_operation(s["operation"], target, auth, policies)
        except AuthorizationError as exc:
            hint = "" if operations else " Para rodar só parte do plano, use --operations."
            raise AuthorizationError(f"{exc}{hint}") from None
    openapi = (_resolve_openapi(approvals["api_testing"], stack, target, target_url)
               if "api_testing" in approvals else None)
    file_ops = {op for op in approvals if policies["operations"][op].get("target", "url") == "file"}
    cloud_ops = {op for op in approvals if policies["operations"][op].get("target", "url") == "cloud"}
    url_ops = set(approvals) - file_ops - cloud_ops
    cloud = _cloud_scope(approvals[min(cloud_ops)]) if cloud_ops else None
    package = resolve_target_file(target, target_file) if file_ops else None
    # Reteste e triagem são lidos e validados antes de executar qualquer ferramenta.
    previous = retest_mod.load_baseline(baseline, target) if baseline else None
    reports_base = output_dir or ENGINE_ROOT / settings["paths"]["reports_dir"]
    triage_path = Path(triage_path) if triage_path else triage_mod.default_path(target, reports_base)
    decisions = triage_mod.load(triage_path)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    audit_id = f"{stamp}-{slug(target.name)}"
    # Duas auditorias no mesmo segundo não podem dividir a pasta: a segunda leria a saída bruta da primeira.
    n = 1
    while (reports_base / audit_id).exists():
        n += 1
        audit_id = f"{stamp}-{slug(target.name)}-{n}"
    out_dir = reports_base / audit_id
    raw_dir = out_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    log = AuditLogger(out_dir / "audit-log.jsonl")
    log.log("audit_started", target=str(target), approved_by=auth.get("approved_by"),
            operations=[s["operation"] for s in selected])
    log.log("detect_stack", tags=stack["tags"], files_scanned=stack["files_scanned"])
    def _alvo(op: str, entry: dict) -> dict:
        if op in file_ops:
            return {"target_file": relative_to(package, target), "sha256": entry.get("sha256")}
        if op in cloud_ops:
            return {"cloud": _cloud_scope(entry)}
        return {"target_url": target_url, "allow_write_methods": entry.get("allow_write_methods") is True}

    for op, entry in approvals.items():   # uso único: marcada antes de executar
        mark_explicit_used(entry, auth, auth_path)
        alvo = {k: v for k, v in _alvo(op, entry).items() if k != "allow_write_methods"}
        log.log("explicit_approval_used", operation=op, **alvo,
                approved_by=entry.get("approved_by"), used_at=entry["used_at"])

    default_timeout = int(settings.get("scan", {}).get("tool_timeout_seconds", 900))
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
        kind = getattr(adapter, "TARGET_KIND", "path")
        tool_target = {"url": target_url, "file": package}.get(kind, target)   # "cloud": usa a aprovação
        # no achado, o pacote aparece com o caminho relativo ao projeto
        finding_target = relative_to(package, target) if kind == "file" else tool_target
        timeout = adapter.timeout(settings) if hasattr(adapter, "timeout") else default_timeout
        tool_settings = {**settings, "runtime": {"approval": approvals.get(s["operation"]), "openapi": openapi}}
        cmd = adapter.build_command(status["path"], tool_target, raw_path, tool_settings)
        result["command"] = [Path(cmd[0]).name, *cmd[1:]]
        log.log("tool_started", tool=name, command=" ".join(result["command"]))
        try:
            code, stderr = runner(cmd, timeout)
            result["exit_code"] = code
            # Código de saída fora do esperado é falha MESMO com arquivo gravado: o OSV-Scanner sem
            # acesso ao OSV.dev sai com 127 e grava um resultado vazio, que pareceria "0 achados".
            if code not in getattr(adapter, "OK_EXIT_CODES", {0}):
                raise RuntimeError(f"código de saída {code}: {stderr.strip()[-500:] or 'sem mensagem'}")
            raw = json.loads(raw_path.read_text(encoding="utf-8") or "null") if raw_path.exists() else None
            if hasattr(adapter, "sanitize_raw") and raw is not None:
                raw = adapter.sanitize_raw(raw)
                write_json(raw_path, raw)
            if hasattr(adapter, "tool_version"):
                result["version"] = adapter.tool_version(raw) or result["version"]
            items = adapter.normalize(raw, finding_target, severity_cfg, status["version"])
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
    for f in findings:      # arquivo de teste/exemplo: continua no relatório, mas vai para o fim da fila
        if is_test_path(f.get("file")):
            f["context"] = "test"
    groups = correlate(findings)
    triage = triage_mod.apply(findings, groups, decisions) if decisions else None
    active = {f["id"] for f in findings if triage_mod.is_active(f)}
    cloud_ran = any(r["operation"] == "cloud_audit" and r["status"] == "success" for r in tool_results)
    audit = {
        "audit_id": audit_id,
        "engine_version": settings["engine"]["version"],
        "target": str(target),
        "target_url": target_url if url_ops else None,
        "target_file": relative_to(package, target) if package else None,
        "cloud": cloud,
        "created_at": utc_now(),
        "authorization": {
            "approved_by": str(auth.get("approved_by", "")),
            "approved_at": str(auth.get("approved_at", "")),
            "environment": str(auth.get("environment", "local")),
            "operations": sorted({s["operation"] for s in selected}),
            "explicit": [{"operation": op, "approved_by": str(e.get("approved_by", "")), "used_at": e["used_at"],
                          **_alvo(op, e)} for op, e in approvals.items()],
        },
        "stack": stack,
        "tool_results": tool_results,
        "findings": findings,
        "summary": summarize(findings),
        "correlation": {**summarize_groups(groups, active), "groups": groups},
        "remediation": build_actions([f for f in findings if f["id"] in active], groups),
        "limitations": BASE_LIMITATIONS
        + ([NO_CLUSTER, _cloud_limitation(cloud)] if cloud_ran else [NO_CLOUD])
        + ([] if url_ops else [NO_DYNAMIC])
        + ([NO_MOBILE_PACKAGE] if MOBILE_TAGS & set(stack["tags"]) and not file_ops else [])
        + ([NO_IAC] if INFRA_TAGS & set(stack["tags"])
           and not any(r["operation"] == "iac_scan" and r["status"] == "success" for r in tool_results) else [])
        + [TOOL_LIMITATIONS[r["tool"]] for r in tool_results
           if r["status"] == "success" and r["tool"] in TOOL_LIMITATIONS],
    }
    if triage is not None:
        audit["triage"] = {"file": triage_path.name, **triage}
        log.log("triage_applied", file=triage_path.name, applied=triage["applied"])
    if previous is not None:
        audit["retest"] = retest_mod.compare(previous, findings, tool_results)
        log.log("retest", baseline=previous["audit_id"], **audit["retest"]["counts"])
    validate(audit, "audit")
    write_json(out_dir / "findings.json", audit)
    write_json(out_dir / "findings.sarif", to_sarif(audit))
    write_reports(audit, out_dir)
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
    p_run.add_argument("--target-url", help="URL do alvo para dast/api_testing (precisa de aprovação explícita)")
    p_run.add_argument("--target-file", help="APK/IPA para mobile_reversing (precisa de aprovação explícita)")
    p_run.add_argument("--cloud-profile", help="perfil da AWS CLI para cloud_audit (precisa de aprovação explícita)")
    p_run.add_argument("--baseline", type=Path, help="findings.json (ou pasta) de uma auditoria anterior: reteste")
    p_run.add_argument("--triage", type=Path, help="arquivo de triagem (padrão: reports/triage/<projeto>.yaml)")
    args = parser.parse_args(argv)

    if args.command == "plan":
        plan = build_plan(args.target)
        print(json.dumps(plan, indent=2, ensure_ascii=False) if args.json else format_plan(plan))
        return 0

    try:
        auth = load_authorization(args.authorization)
        ops = [o.strip() for o in args.operations.split(",")] if args.operations else None
        out_dir = run_audit(args.target, auth, ops, args.output_dir, target_url=args.target_url,
                            auth_path=args.authorization, target_file=args.target_file,
                            cloud_profile=args.cloud_profile, baseline=args.baseline, triage_path=args.triage)
    except AuthorizationError as exc:
        print(f"BLOQUEADO pelo modo Guided: {exc}", file=sys.stderr)
        return 2
    except (retest_mod.RetestError, triage_mod.TriageError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 2
    audit = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
    print(f"Auditoria concluída: {out_dir}")
    print(f"Achados: {audit['summary']['total']} " + json.dumps(audit["summary"]["by_severity"]))
    for r in audit["tool_results"]:
        print(f"  {r['tool']}: {r['status']}" + (f" ({r['error']})" if r["error"] else ""))
    if "triage" in audit:
        t = audit["triage"]
        print(f"Triagem: {t['applied']} decisão(ões) aplicada(s) "
              f"({t['false_positive']} falso positivo, {t['accepted_risk']} risco aceito, {t['confirmed']} confirmado)")
    if "retest" in audit:
        c = audit["retest"]["counts"]
        print(f"Reteste x {audit['retest']['baseline_id']}: {c['fixed']} corrigido(s), {c['still_open']} "
              f"continua(m), {c['new']} novo(s), {c['not_verified']} não verificado(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
