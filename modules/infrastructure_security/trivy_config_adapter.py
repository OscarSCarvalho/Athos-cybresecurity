"""Adaptador Trivy para configurações (trivy config): Dockerfile, Kubernetes, Terraform,
CloudFormation e Helm. O mesmo binário do Trivy da Fase 2, outro modo de uso.

Regras do catálogo do Athos (iac.CHECKS) usam a severidade do Athos; as demais, a do Trivy.
"""
from __future__ import annotations

from modules.infrastructure_security.iac import RULE_TO_CHECK, build_finding, merge_same_fingerprint

TOOL = "trivy-config"
TOOL_CODE = "TCF"
OPERATION = "iac_scan"
CATEGORY = "infrastructure_security"
RULE_TOOL = "trivy"          # nome usado no catálogo de equivalências


def build_command(binary: str, target, raw_path, settings: dict) -> list[str]:
    cmd = [binary, "config", "--format", "json", "--output", str(raw_path), "--quiet"]
    for d in settings.get("scan", {}).get("exclude_dirs", []):
        cmd += ["--skip-dirs", f"**/{d}"]
    return [*cmd, str(target)]


def sanitize_raw(raw: dict | None) -> dict | None:
    """Tira CauseMetadata.Code: o Trivy copia as linhas do arquivo (com senhas, se houver)."""
    for result in (raw or {}).get("Results") or []:
        for m in result.get("Misconfigurations") or []:
            (m.get("CauseMetadata") or {}).pop("Code", None)
    return raw


def normalize(raw: dict | None, target, severity_cfg: dict, tool_version: str | None = None) -> list[dict]:
    mapping = severity_cfg.get("tool_mapping", {}).get("trivy", {})
    findings = []
    for result in (raw or {}).get("Results") or []:
        file = str(result.get("Target") or "").replace("\\", "/")
        for m in result.get("Misconfigurations") or []:
            if m.get("Status") != "FAIL":
                continue
            rule = str(m.get("ID") or m.get("AVDID") or "?")
            cause = m.get("CauseMetadata") or {}
            resource = cause.get("Resource") if result.get("Type") in ("terraform", "cloudformation") else None
            findings.append(build_finding(
                tool=TOOL, tool_code=TOOL_CODE, tool_version=tool_version, rule_id=rule, file=file,
                resource=resource or None, line=cause.get("StartLine"), end_line=cause.get("EndLine"),
                title=str(m.get("Title") or rule),
                severity=mapping.get(str(m.get("Severity")).upper(), mapping.get("default", "Medium")),
                evidence=f"Trivy {rule} ({m.get('Severity')}): {m.get('Message', '')}",
                recommendation=str(m.get("Resolution") or "-"),
                references=[m["PrimaryURL"]] if m.get("PrimaryURL") else None,
                check=RULE_TO_CHECK.get((RULE_TOOL, rule))))
    return merge_same_fingerprint(findings)
