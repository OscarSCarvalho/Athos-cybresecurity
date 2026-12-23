"""Adaptador da verificação embutida de cabeçalhos HTTP (scripts/http_check.py).

Operação `dast` (aprovação explícita): faz uma requisição GET à URL aprovada.
"""
from __future__ import annotations

from scripts.common import ENGINE_ROOT

from modules.web_security.web import CHECKS, build_finding

TOOL = "http-headers"
TOOL_CODE = "HH"
OPERATION = "dast"
CATEGORY = "web_security"
TARGET_KIND = "url"      # recebe a URL aprovada em vez da pasta do projeto

IMPACT = ("Cabeçalhos de segurança ausentes ou cookies sem proteção deixam o navegador do usuário "
          "mais exposto a XSS, clickjacking, roubo de sessão e vazamento de informações.")


def build_command(binary: str, target: str, raw_path, settings: dict) -> list[str]:
    return [binary, str(ENGINE_ROOT / "scripts" / "http_check.py"), str(target), "--output", str(raw_path)]


def normalize(raw: dict | None, target: str, severity_cfg: dict, tool_version: str | None = None) -> list[dict]:
    raw = raw or {}
    url = raw.get("url") or str(target)
    findings = []
    for check in raw.get("checks", []):
        if check.get("passed") or check.get("id") not in CHECKS:
            continue
        title, severity, cwe, _zap_id, recommendation = CHECKS[check["id"]]
        if check["id"] == "plain_http" and raw.get("local_target"):
            severity = "Informational"   # laboratório local sem TLS é esperado
        crypto = check["id"] in ("plain_http", "hsts")
        findings.append(build_finding(
            tool=TOOL, tool_code=TOOL_CODE, tool_version=tool_version, category=CATEGORY,
            key=f"check:{check['id']}", target_url=url, title=title, severity=severity, cwes=[cwe],
            endpoint=url, evidence=f"{check.get('detail', '')} (HTTP {raw.get('status')})",
            impact=IMPACT, recommendation=recommendation, rule_id=check["id"],
            references=["https://owasp.org/www-project-secure-headers/"],
            owasp=["A04:2025 - Cryptographic Failures" if crypto else "A02:2025 - Security Misconfiguration"],
        ))
    return findings
