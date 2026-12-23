"""Gera o relatório técnico em Markdown a partir de findings.json (audit.schema.json).

Uso:
    python scripts/generate_report.py reports/<auditoria>/findings.json [-o report.md]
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

from scripts.common import ENGINE_ROOT, SEVERITY_ORDER, redact  # noqa: E402

TEMPLATE = ENGINE_ROOT / "templates" / "technical_report.md"
STATUS_PT = {"success": "concluída", "failed": "falhou", "skipped": "pulada",
             "not_installed": "não instalada"}


def _cell(text) -> str:
    return redact(str(text if text is not None else "-")).replace("|", "\\|").replace("\n", " ")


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


def _summary(summary: dict) -> str:
    lines = ["| Severidade | Quantidade |", "| --- | --- |"]
    lines += [f"| {s} | {summary['by_severity'].get(s, 0)} |" for s in SEVERITY_ORDER]
    lines.append(f"| **Total** | **{summary['total']}** |")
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


def _findings(findings: list[dict]) -> str:
    if not findings:
        return ("Nenhum achado nas ferramentas executadas. Isso **não** garante ausência de "
                "vulnerabilidades; veja as limitações.")
    blocks = []
    for f in findings:
        loc = f.get("file") or f["location"].get("endpoint") or "-"
        if f["location"].get("start_line"):
            loc += f":{f['location']['start_line']}"
        blocks.append("\n".join([
            f"### [{f['severity']}] {_cell(f['title'])}",
            "",
            "| Campo | Valor |",
            "| --- | --- |",
            f"| ID | `{f['id']}` |",
            f"| Categoria | {f['category']} |",
            f"| Local | `{_cell(loc)}` |",
            f"| CVE | {f.get('cve') or '-'} |",
            f"| CWE | {', '.join(f.get('cwe') or []) or '-'} |",
            f"| OWASP | {_cell(', '.join(f.get('owasp') or []) or '-')} |",
            f"| Ferramenta | {f['tool']['name']} (`{_cell(f['tool'].get('rule_id'))}`) |",
            f"| Status | {f['status']} / {f['verification']} |",
            "",
            f"**Evidência:** {_cell(f.get('evidence'))}",
            "",
            f"**Impacto:** {_cell(f.get('impact'))}",
            "",
            f"**Recomendação:** {_cell(f.get('recommendation'))}",
        ]))
    return "\n\n".join(blocks)


def _cloud(cloud: dict | None) -> str:
    if not cloud:
        return "-"
    return (f"{cloud['provider']} {cloud['account_id']} (perfil {cloud['profile']}; regiões "
            f"{', '.join(cloud['regions'])}; serviços {', '.join(cloud['services'])})")


def render(audit: dict) -> str:
    auth = audit.get("authorization", {})
    limitations = audit.get("limitations") or []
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
        summary=_summary(audit["summary"]),
        tools=_tools(audit.get("tool_results", [])),
        findings=_findings(audit.get("findings", [])),
        limitations="\n".join(f"- {_cell(item)}" for item in limitations) or "-",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gerador de relatório do Athos")
    parser.add_argument("findings", type=Path)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    audit = json.loads(args.findings.read_text(encoding="utf-8"))
    out = args.output or args.findings.with_name("report.md")
    out.write_text(render(audit), encoding="utf-8")
    print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
