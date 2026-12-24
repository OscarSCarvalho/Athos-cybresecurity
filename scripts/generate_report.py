"""Gera os relatórios em Markdown a partir de findings.json (audit.schema.json):

- report.md: relatório técnico, com os achados agrupados pela correlação;
- executive.md: resumo em linguagem simples para quem não é técnico;
- remediation-plan.md: ações ordenadas por prioridade.

Uso:
    python scripts/generate_report.py reports/<auditoria>/findings.json [-o pasta]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from string import Template

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common import ENGINE_ROOT, SEVERITY_ORDER, load_config, redact  # noqa: E402
from scripts.correlate import correlate, summarize_groups  # noqa: E402
from scripts.remediation import PRIORITY_LABEL, build_actions, location  # noqa: E402

TEMPLATES = ENGINE_ROOT / "templates"
TEMPLATE = TEMPLATES / "technical_report.md"
OUTPUTS = {"technical": "report.md", "executive": "executive.md", "remediation": "remediation-plan.md"}
STATUS_PT = {"success": "concluída", "failed": "falhou", "skipped": "pulada",
             "not_installed": "não instalada"}
SEVERITY_PT = {"Critical": "Crítica", "High": "Alta", "Medium": "Média", "Low": "Baixa",
               "Informational": "Informativa"}
OPERATIONS_PT = {"secrets_scan": "segredos no código", "sast": "código-fonte",
                 "dependency_scan": "dependências", "iac_scan": "infraestrutura como código",
                 "dast": "aplicação web (teste dinâmico)", "api_testing": "API (teste dinâmico)",
                 "mobile_reversing": "pacote do app (APK/IPA)", "cloud_audit": "conta cloud"}
TOP_RISKS = 5
FIRST_ACTIONS = 5


def _cell(text) -> str:
    return redact(str(text if text is not None else "-")).replace("|", "\\|").replace("\n", " ")


def _text(text) -> str:
    return redact(" ".join(str(text if text is not None else "-").split()))


def groups_of(audit: dict) -> list[dict]:
    """Grupos da correlação gravados na auditoria (ou calculados, para auditorias antigas)."""
    saved = (audit.get("correlation") or {}).get("groups")
    return saved if saved is not None else correlate(audit.get("findings", []))


def actions_of(audit: dict) -> list[dict]:
    saved = audit.get("remediation")
    return saved if saved is not None else build_actions(audit.get("findings", []), groups_of(audit))


# --------------------------------------------------------------------------- #
# Relatório técnico
# --------------------------------------------------------------------------- #
def _stack(stack: dict) -> str:
    labels = {"languages": "Linguagens", "frameworks": "Frameworks", "databases": "Bancos de dados",
              "infrastructure": "Infraestrutura", "cloud": "Cloud", "mobile": "Mobile", "api": "APIs",
              "dependencies": "Manifestos de dependências"}
    rows = []
    for key, label in labels.items():
        value = stack.get(key) or []
        if isinstance(value, dict):
            value = [f"{k} ({v} arquivos)" for k, v in value.items()]
        rows.append(f"- **{label}:** {', '.join(value) if value else '-'}")
    return "\n".join(rows)


def _summary(summary: dict, groups: list[dict]) -> str:
    gsum = summarize_groups(groups)
    lines = ["| Severidade | Problemas | Apontamentos das ferramentas |", "| --- | --- | --- |"]
    lines += [f"| {s} | {gsum['by_severity'].get(s, 0)} | {summary['by_severity'].get(s, 0)} |"
              for s in SEVERITY_ORDER]
    lines.append(f"| **Total** | **{gsum['total']}** | **{summary['total']}** |")
    lines += ["", "*Problemas* juntam os apontamentos de ferramentas/regras diferentes sobre o mesmo ponto "
              f"(correlação). {gsum['multiple_tools']} problema(s) foram apontados por mais de uma ferramenta."]
    return "\n".join(lines)


def _tools(results: list[dict]) -> str:
    if not results:
        return "Nenhuma ferramenta executada."
    lines = ["| Ferramenta | Versão | Operação | Status | Achados | Observação |",
             "| --- | --- | --- | --- | --- | --- |"]
    for r in results:
        lines.append(f"| {r['tool']} | {_cell(r.get('version'))} | {r['operation']} | "
                     f"{STATUS_PT.get(r['status'], r['status'])} | {r.get('findings_count', 0)} | "
                     f"{_cell(r.get('error') or '')} |")
    return "\n".join(lines)


def _finding_block(f: dict, group: dict) -> str:
    lines = [
        f"### [{f['severity']}] {_cell(f['title'])}",
        "",
        "| Campo | Valor |",
        "| --- | --- |",
        f"| ID | `{f['id']}` |",
        f"| Categoria | {f['category']} |",
        f"| Local | `{_cell(location(f))}` |",
        f"| CVE | {f.get('cve') or '-'} |",
        f"| CWE | {', '.join(group['cwe'] or f.get('cwe') or []) or '-'} |",
        f"| OWASP | {_cell(', '.join(f.get('owasp') or []) or '-')} |",
        f"| Ferramenta | {f['tool']['name']} (`{_cell(f['tool'].get('rule_id'))}`) |",
        f"| Status | {f['status']} / {f['verification']} |",
    ]
    if group["multiple_tools"]:
        lines.append(f"| Correlação | apontado por {len(group['tools'])} ferramentas "
                     f"({', '.join(group['tools'])}): maior confiança, ainda *detectado* |")
    lines += ["", f"**Evidência:** {_cell(f.get('evidence'))}", "",
              f"**Impacto:** {_cell(f.get('impact'))}", "",
              f"**Recomendação:** {_cell(f.get('recommendation'))}"]
    return "\n".join(lines)


def _findings(findings: list[dict], groups: list[dict]) -> str:
    if not findings:
        return ("Nenhum achado nas ferramentas executadas. Isso **não** garante ausência de "
                "vulnerabilidades; veja as limitações.")
    by_id = {f["id"]: f for f in findings}
    blocks = []
    for g in groups:
        members = [by_id[i] for i in g["finding_ids"] if i in by_id]
        if not members:
            continue
        block = _finding_block(members[0], g)
        if len(members) > 1:
            rows = ["", "**Também apontado por:**", "", "| ID | Ferramenta | Regra | Severidade | Título |",
                    "| --- | --- | --- | --- | --- |"]
            rows += [f"| `{m['id']}` | {m['tool']['name']} | `{_cell(m['tool'].get('rule_id'))}` | "
                     f"{m['severity']} | {_cell(m['title'])} |" for m in members[1:]]
            block += "\n" + "\n".join(rows)
        blocks.append(block)
    return "\n\n".join(blocks)


def _cloud(cloud: dict | None) -> str:
    if not cloud:
        return "-"
    return (f"{cloud['provider']} {cloud['account_id']} (perfil {cloud['profile']}; regiões "
            f"{', '.join(cloud['regions'])}; serviços {', '.join(cloud['services'])})")


def render(audit: dict) -> str:
    auth = audit.get("authorization", {})
    limitations = audit.get("limitations") or []
    groups = groups_of(audit)
    return Template(TEMPLATE.read_text(encoding="utf-8")).safe_substitute(
        audit_id=audit["audit_id"],
        target=audit["target"],
        target_url=_cell(audit.get("target_url") or "-"),
        target_file=_cell(audit.get("target_file") or "-"),
        cloud=_cell(_cloud(audit.get("cloud"))),
        created_at=audit["created_at"],
        approved_by=_cell(auth.get("approved_by")),
        approved_at=_cell(auth.get("approved_at")),
        environment=_cell(auth.get("environment")),
        operations=", ".join(auth.get("operations", [])) or "-",
        engine_version=audit.get("engine_version", "-"),
        stack=_stack(audit.get("stack", {})),
        summary=_summary(audit["summary"], groups),
        tools=_tools(audit.get("tool_results", [])),
        findings=_findings(audit.get("findings", []), groups),
        limitations="\n".join(f"- {_cell(item)}" for item in limitations) or "-",
    )


# --------------------------------------------------------------------------- #
# Relatório executivo
# --------------------------------------------------------------------------- #
def _project(audit: dict) -> str:
    return _text(Path(str(audit.get("target") or "projeto")).name or "projeto")


def _date(iso: str) -> str:
    """2026-12-24T19:05:26+00:00 -> 2026-12-24 19:05 UTC"""
    return f"{iso[:10]} {iso[11:16]} UTC" if len(iso) >= 16 and iso[10] == "T" else iso


def _scope(audit: dict) -> str:
    ops = (audit.get("authorization") or {}).get("operations") or []
    return _cell(", ".join(OPERATIONS_PT.get(op, op) for op in ops) or "-")


def risk_level(groups: list[dict]) -> tuple[str, str, str]:
    severities = {g["severity"] for g in groups}
    if "Critical" in severities or any(g["category"] == "secrets" for g in groups):
        return "🔴", "Crítico", "Há problemas que pedem ação imediata."
    if "High" in severities:
        return "🟠", "Alto", "Há problemas graves que devem ser corrigidos em breve."
    if "Medium" in severities:
        return "🟡", "Moderado", "Não há problemas graves, mas há pontos importantes a corrigir."
    return ("🟢", "Baixo", "As ferramentas executadas não apontaram problemas relevantes. Isso não "
            "garante que o projeto esteja seguro.")


def explain(group: dict, explanations: dict) -> str:
    by_cwe = explanations.get("by_cwe") or {}
    for cwe in group.get("cwe") or []:
        if cwe in by_cwe:
            return by_cwe[cwe]
    by_cat = explanations.get("by_category") or {}
    return by_cat.get(group["category"]) or by_cat.get("default", "")


def _area(category: str, explanations: dict) -> str:
    return (explanations.get("categories") or {}).get(category, category)


def _overview(audit: dict, groups: list[dict]) -> str:
    gsum = summarize_groups(groups)
    counts = ", ".join(f"{gsum['by_severity'][s]} {SEVERITY_PT[s].lower()}(s)"
                       for s in SEVERITY_ORDER if gsum["by_severity"][s])
    lines = [f"- **{gsum['total']} problema(s)** encontrados" + (f": {counts}." if counts else ".")]
    if gsum["multiple_tools"]:
        lines.append(f"- {gsum['multiple_tools']} deles foram apontados por mais de uma ferramenta "
                     "(mais confiança de que são reais).")
    lines.append(f"- As ferramentas fizeram {audit['summary']['total']} apontamento(s); apontamentos "
                 "repetidos sobre o mesmo ponto contam como um problema só.")
    not_ok = [r for r in audit.get("tool_results", []) if r["status"] != "success"]
    if not_ok:
        names = ", ".join(f"{r['tool']} ({STATUS_PT.get(r['status'], r['status'])})" for r in not_ok)
        lines.append(f"- ⚠️ **Resultado incompleto:** {len(not_ok)} ferramenta(s) não rodaram: {_text(names)}.")
    return "\n".join(lines)


def _areas(groups: list[dict], explanations: dict) -> str:
    if not groups:
        return "Nenhum problema encontrado nas áreas verificadas."
    by_area: dict[str, list[dict]] = {}
    for g in groups:
        by_area.setdefault(g["category"], []).append(g)
    rows = ["| Área | Problemas | Mais grave |", "| --- | --- | --- |"]
    for cat, items in sorted(by_area.items(), key=lambda kv: min(SEVERITY_ORDER.index(g["severity"]) for g in kv[1])):
        worst = min((g["severity"] for g in items), key=SEVERITY_ORDER.index)
        rows.append(f"| {_area(cat, explanations)} | {len(items)} | {SEVERITY_PT[worst]} |")
    return "\n".join(rows)


def _top_risks(groups: list[dict], explanations: dict) -> str:
    relevant = [g for g in groups if g["severity"] in ("Critical", "High", "Medium")][:TOP_RISKS]
    if not relevant:
        return "Nenhum risco crítico, alto ou médio foi apontado."
    items = []
    for n, g in enumerate(relevant, 1):
        where = f"{g['file']}:{g['start_line']}" if g.get("file") and g.get("start_line") else (g.get("file") or "")
        extra = " — apontado por mais de uma ferramenta" if g["multiple_tools"] else ""
        items.append(f"{n}. **[{SEVERITY_PT[g['severity']]}] {_area(g['category'], explanations)}:** "
                     f"{_text(g['title'])}" + (f" (`{_text(where)}`)" if where else "") + extra + "\n"
                     f"   - *O que pode acontecer:* {explain(g, explanations)}")
    return "\n".join(items)


def _first_actions(actions: list[dict]) -> str:
    if not actions:
        return "Nenhuma ação necessária a partir das ferramentas executadas."
    items = [f"{n}. **{a['priority']} ({PRIORITY_LABEL[a['priority']]}):** {_text(a['title'])}"
             + (f" — resolve {len(a['finding_ids'])} apontamento(s)" if len(a["finding_ids"]) > 1 else "")
             for n, a in enumerate(actions[:FIRST_ACTIONS], 1)]
    rest = len(actions) - FIRST_ACTIONS
    if rest == 1:
        items.append("\nA outra ação está no plano de remediação.")
    elif rest > 1:
        items.append(f"\nAs outras {rest} ações estão no plano de remediação.")
    return "\n".join(items)


def render_executive(audit: dict) -> str:
    auth = audit.get("authorization", {})
    groups = groups_of(audit)
    explanations = load_config("explanations")
    icon, level, sentence = risk_level(groups)
    limitations = audit.get("limitations") or []
    return Template((TEMPLATES / "executive_report.md").read_text(encoding="utf-8")).safe_substitute(
        project=_project(audit),
        created_at=_date(audit["created_at"]),
        approved_by=_cell(auth.get("approved_by")),
        approved_at=_cell(auth.get("approved_at")),
        scope=_scope(audit),
        audit_id=audit["audit_id"],
        risk=f"**Nível de risco: {icon} {level}.** {sentence}",
        overview=_overview(audit, groups),
        areas=_areas(groups, explanations),
        top_risks=_top_risks(groups, explanations),
        first_actions=_first_actions(actions_of(audit)),
        not_covered="\n".join(f"- {_text(item)}" for item in limitations) or "-",
    )


# --------------------------------------------------------------------------- #
# Plano de remediação
# --------------------------------------------------------------------------- #
def _action_block(a: dict) -> str:
    locs = ", ".join(f"`{_cell(loc)}`" for loc in a["locations"])
    if a["more_locations"]:
        locs += f" e mais {a['more_locations']}"
    lines = [f"### {a['id']} — {_cell(a['title'])}", "",
             f"- **Prioridade:** {a['priority']} ({PRIORITY_LABEL[a['priority']]}) · "
             f"**Severidade:** {SEVERITY_PT[a['severity']]} · **Área:** {a['category']}",
             f"- **Onde:** {locs or '-'}",
             f"- **Resolve:** {len(a['finding_ids'])} apontamento(s): "
             + ", ".join(f"`{i}`" for i in a["finding_ids"])]
    if a["cves"]:
        lines.append(f"- **CVEs:** {', '.join(a['cves'])}")
    lines += ["", f"**O que fazer:** {_cell(a['action'])}"]
    lines += [f"\n> {_cell(note)}" for note in a["notes"]]
    return "\n".join(lines)


def render_remediation(audit: dict) -> str:
    actions = actions_of(audit)
    if actions:
        summary = ["| Ação | Prioridade | Severidade | O que fazer | Apontamentos |", "| --- | --- | --- | --- | --- |"]
        summary += [f"| {a['id']} | {a['priority']} | {SEVERITY_PT[a['severity']]} | {_cell(a['title'])} | "
                    f"{len(a['finding_ids'])} |" for a in actions]
        body = "\n\n".join(_action_block(a) for a in actions)
    else:
        summary, body = ["Nenhuma ação necessária a partir das ferramentas executadas."], "-"
    return Template((TEMPLATES / "remediation_plan.md").read_text(encoding="utf-8")).safe_substitute(
        project=_project(audit),
        audit_id=audit["audit_id"],
        created_at=audit["created_at"],
        total_actions=len(actions),
        total_problems=sum(a["problems"] for a in actions),
        summary="\n".join(summary),
        actions=body,
    )


def write_reports(audit: dict, out_dir: Path) -> dict[str, Path]:
    out_dir = Path(out_dir)
    renders = {"technical": render, "executive": render_executive, "remediation": render_remediation}
    paths = {}
    for kind, fn in renders.items():
        paths[kind] = out_dir / OUTPUTS[kind]
        paths[kind].write_text(fn(audit), encoding="utf-8")
    return paths


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gerador de relatórios do Athos")
    parser.add_argument("findings", type=Path)
    parser.add_argument("-o", "--output-dir", type=Path, help="pasta de saída (padrão: a do findings.json)")
    args = parser.parse_args(argv)
    audit = json.loads(args.findings.read_text(encoding="utf-8"))
    for path in write_reports(audit, args.output_dir or args.findings.parent).values():
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
