"""Adaptador Checkov (Terraform, CloudFormation, Kubernetes, Helm, Dockerfile...).

Roda pela imagem Docker oficial, sem rede e só leitura (scripts/checkov_scan.py). O Checkov
gratuito não informa severidade: regras do catálogo do Athos (iac.CHECKS) usam a severidade do
Athos; as demais ficam Low (config/severity.yaml, tool_mapping.checkov).
"""
from __future__ import annotations

import sys

from scripts.common import ENGINE_ROOT

from modules.infrastructure_security.iac import RULE_TO_CHECK, build_finding, merge_same_fingerprint

TOOL = "checkov"
TOOL_CODE = "CKV"
OPERATION = "iac_scan"
CATEGORY = "infrastructure_security"

KEEP_CHECK_FIELDS = ("check_id", "check_name", "file_path", "file_line_range", "resource", "guideline")
TERRAFORM_LIKE = {"terraform", "terraform_plan", "cloudformation", "bicep", "arm", "serverless"}


def build_command(binary: str, target, raw_path, settings: dict) -> list[str]:
    return [sys.executable, str(ENGINE_ROOT / "scripts" / "checkov_scan.py"), str(target),
            "--output", str(raw_path), "--docker", binary]


def _reports(raw) -> list[dict]:
    if isinstance(raw, dict):
        return [raw]
    return [r for r in raw or [] if isinstance(r, dict)]


def tool_version(raw) -> str | None:
    for report in _reports(raw):
        version = (report.get("summary") or {}).get("checkov_version")
        if version:
            return str(version)
    return None


def sanitize_raw(raw):
    """Guarda só o essencial das falhas. Fica de fora check_result.entity e code_block, que copiam
    o recurso inteiro (com senhas, se houver), e a lista de verificações que passaram."""
    clean = []
    for report in _reports(raw):
        failed = (report.get("results") or {}).get("failed_checks") or []
        clean.append({"check_type": report.get("check_type"), "summary": report.get("summary"),
                      "failed_checks": [{k: c.get(k) for k in KEEP_CHECK_FIELDS} for c in failed]})
    return clean


def normalize(raw, target, severity_cfg: dict, tool_version_: str | None = None) -> list[dict]:
    default = severity_cfg.get("tool_mapping", {}).get(TOOL, {}).get("default", "Low")
    version = tool_version(raw) or tool_version_
    findings = []
    for report in _reports(raw):
        checks = report.get("failed_checks")
        if checks is None:                       # saída bruta ainda não limpa
            checks = (report.get("results") or {}).get("failed_checks") or []
        terraform_like = report.get("check_type") in TERRAFORM_LIKE
        for c in checks:
            rule = str(c.get("check_id") or "?")
            file = str(c.get("file_path") or "").lstrip("/")
            lines = c.get("file_line_range") or [None, None]
            resource = str(c.get("resource") or "") if terraform_like else None
            guideline = c.get("guideline")
            findings.append(build_finding(
                tool=TOOL, tool_code=TOOL_CODE, tool_version=version, rule_id=rule, file=file,
                resource=resource or None, line=lines[0], end_line=lines[-1],
                title=str(c.get("check_name") or rule), severity=default,
                evidence=f"Checkov {rule}: {c.get('check_name', '')} (recurso {c.get('resource', '-')}).",
                recommendation="Corrija conforme a regra do Checkov indicada (veja a referência).",
                references=[guideline] if guideline else [f"https://www.checkov.io/5.Policy%20Index/all.html"],
                check=RULE_TO_CHECK.get((TOOL, rule))))
    return merge_same_fingerprint(findings)
