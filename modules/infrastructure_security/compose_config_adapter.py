"""Adaptador da verificação embutida de docker-compose (scripts/compose_check.py).

Operação `iac_scan` (aprovação inicial): só lê os arquivos docker-compose do próprio projeto.
"""
from __future__ import annotations

from scripts.common import ENGINE_ROOT

from modules.infrastructure_security.iac import CHECKS, build_finding

TOOL = "compose-config"
TOOL_CODE = "DCC"
OPERATION = "iac_scan"
CATEGORY = "container_security"


def build_command(binary: str, target, raw_path, settings: dict) -> list[str]:
    return [binary, str(ENGINE_ROOT / "scripts" / "compose_check.py"), str(target), "--output", str(raw_path)]


def normalize(raw: dict | None, target, severity_cfg: dict, tool_version: str | None = None) -> list[dict]:
    findings = []
    for issue in (raw or {}).get("issues", []):
        if issue.get("id") not in CHECKS:
            continue
        findings.append(build_finding(
            tool=TOOL, tool_code=TOOL_CODE, tool_version=tool_version, rule_id=issue["id"],
            file=issue.get("file") or "?", resource=f"serviço {issue.get('service')}", line=issue.get("line"),
            end_line=None, title="", severity="", evidence=issue.get("detail", ""), recommendation="",
            check=issue["id"]))
    return findings
