"""Adaptador da verificação embutida de manifestos mobile (scripts/mobile_check.py).

Operação `sast` (aprovação inicial): só lê AndroidManifest.xml, Network Security Config,
build.gradle e Info.plist do próprio projeto.
"""
from __future__ import annotations

from scripts.common import ENGINE_ROOT

from modules.mobile_security.mobile import CHECKS, check_finding

TOOL = "mobile-config"
TOOL_CODE = "MC"
OPERATION = "sast"
CATEGORY = "mobile_security"


def build_command(binary: str, target, raw_path, settings: dict) -> list[str]:
    return [binary, str(ENGINE_ROOT / "scripts" / "mobile_check.py"), str(target), "--output", str(raw_path)]


def normalize(raw: dict | None, target, severity_cfg: dict, tool_version: str | None = None) -> list[dict]:
    findings = []
    for issue in (raw or {}).get("issues", []):
        if issue.get("id") not in CHECKS:
            continue
        findings.append(check_finding(
            issue["id"], tool=TOOL, tool_code=TOOL_CODE, tool_version=tool_version,
            app_id=issue.get("app_id") or issue.get("file") or "?", component=issue.get("component"),
            file=issue.get("file"), line=issue.get("line"), evidence=issue.get("detail", ""),
            rule_id=issue["id"]))
    return findings
