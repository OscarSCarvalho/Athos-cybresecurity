"""Exporta findings.json (audit.schema.json) para SARIF 2.1.0.

SARIF é o formato aceito por GitHub Code Scanning, VS Code (SARIF Viewer) e outras
ferramentas. Um "run" por ferramenta; os textos já vêm mascarados do findings.json e passam
de novo por redact().

Uso:
    python scripts/export_sarif.py reports/<auditoria>/findings.json [-o findings.sarif]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common import redact, write_json  # noqa: E402

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVELS = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note",
          "Informational": "note"}
# Nota usada pelo GitHub para ordenar ("security-severity", 0 a 10)
SECURITY_SEVERITY = {"Critical": "9.5", "High": "8.0", "Medium": "5.5", "Low": "2.0",
                     "Informational": "0.0"}


def _result(f: dict) -> dict:
    result = {
        "ruleId": f["tool"].get("rule_id") or f["id"],
        "level": LEVELS[f["severity"]],
        "message": {"text": redact(f"{f['title']}. {f.get('evidence', '')}")},
        "partialFingerprints": {"athosFingerprint/v1": f["fingerprint"]},
        "properties": {"athos_id": f["id"], "severity": f["severity"], "category": f["category"],
                       "verification": f["verification"], "status": f["status"],
                       "cve": f.get("cve"), "cwe": f.get("cwe", [])},
    }
    if f.get("file"):
        location = {"artifactLocation": {"uri": f["file"], "uriBaseId": "%SRCROOT%"}}
        start = f["location"].get("start_line")
        if start and start >= 1:
            location["region"] = {"startLine": start}
            end = f["location"].get("end_line")
            if end and end >= start:
                location["region"]["endLine"] = end
        result["locations"] = [{"physicalLocation": location}]
    elif f["location"].get("endpoint"):
        endpoint = f["location"]["endpoint"]
        if endpoint.startswith(("http://", "https://")):
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": endpoint}}}]
        else:   # ex.: "GET /api/items/{id}" (operação da API)
            result["locations"] = [{"logicalLocations": [{"fullyQualifiedName": endpoint, "kind": "function"}]}]
    return result


def _rule(f: dict) -> dict:
    rule = {
        "id": f["tool"].get("rule_id") or f["id"],
        "shortDescription": {"text": redact(f["title"])[:200]},
        "help": {"text": redact(f.get("recommendation", "")) or "-"},
        "properties": {"security-severity": SECURITY_SEVERITY[f["severity"]],
                       "tags": ["security", f["category"], *f.get("cwe", [])]},
    }
    if f.get("references"):
        rule["helpUri"] = f["references"][0]
    return rule


def to_sarif(audit: dict) -> dict:
    by_tool: dict[str, list[dict]] = {}
    versions = {r["tool"]: r.get("version") for r in audit.get("tool_results", [])}
    for r in audit.get("tool_results", []):
        if r["status"] == "success":
            by_tool.setdefault(r["tool"], [])
    for f in audit.get("findings", []):
        by_tool.setdefault(f["tool"]["name"], []).append(f)

    runs = []
    for tool, findings in by_tool.items():
        rules: dict[str, dict] = {}
        for f in findings:
            rules.setdefault(f["tool"].get("rule_id") or f["id"], _rule(f))
        driver = {"name": tool, "informationUri": "https://github.com/OscarSCarvalho/Athos-cybresecurity",
                  "rules": list(rules.values())}
        version = versions.get(tool) or next((f["tool"].get("version") for f in findings
                                              if f["tool"].get("version")), None)
        if version:
            driver["version"] = str(version)
        runs.append({
            "tool": {"driver": driver},
            "originalUriBaseIds": {"%SRCROOT%": {"uri": Path(audit["target"]).resolve().as_uri() + "/"}},
            "results": [_result(f) for f in findings],
            "properties": {"athos_audit_id": audit["audit_id"]},
        })
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": runs}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Exporta findings.json do Athos para SARIF 2.1.0")
    parser.add_argument("findings", type=Path)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    audit = json.loads(args.findings.read_text(encoding="utf-8"))
    out = args.output or args.findings.with_name("findings.sarif")
    write_json(out, to_sarif(audit))
    print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
