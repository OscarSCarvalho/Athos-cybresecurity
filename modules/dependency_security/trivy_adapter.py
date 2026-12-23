"""Adaptador Trivy (somente dependências nesta fase: `trivy fs --scanners vuln`).

Imagens de container e IaC ficam para a Fase 5. Na primeira execução o Trivy baixa o banco
de vulnerabilidades (precisa de internet). Achados iguais aos do OSV-Scanner (mesmo pacote,
manifesto e CVE) são unificados pelo dedupe do engine.
"""
from __future__ import annotations

from pathlib import Path

from modules.dependency_security.sca import build_finding, cvss_version, purl_type
from scripts.common import relative_to

TOOL = "trivy"
TOOL_CODE = "TV"
OPERATION = "dependency_scan"
CATEGORY = "dependency_security"


def build_command(binary: str, target: Path, raw_path: Path, settings: dict) -> list[str]:
    return [binary, "fs", "--scanners", "vuln", "--format", "json", "--output", str(raw_path),
            "--quiet", "--exit-code", "0", str(target)]


def _cvss(vuln: dict) -> dict | None:
    """Nota da fonte usada pelo Trivy para a severidade (ou NVD); prefere CVSS 4.0."""
    sources = vuln.get("CVSS") or {}
    for src in [vuln.get("SeveritySource"), "nvd", "ghsa", *sources]:
        data = sources.get(src) or {}
        for score_key, vector_key in (("V40Score", "V40Vector"), ("V3Score", "V3Vector")):
            version = cvss_version(data.get(vector_key))
            if data.get(score_key) is not None and version:
                return {"score": float(data[score_key]), "version": version, "vector": data[vector_key]}
    return None


def normalize(raw: dict | None, target: Path, severity_cfg: dict, tool_version: str | None = None) -> list[dict]:
    mapping = severity_cfg.get("tool_mapping", {}).get(TOOL, {})
    findings = []
    for result in (raw or {}).get("Results") or []:
        manifest = relative_to(result.get("Target", ""), target) or None
        for vuln in result.get("Vulnerabilities") or []:
            name = vuln.get("PkgName", "?")
            purl = (vuln.get("PkgIdentifier") or {}).get("PURL")
            fixed = str(vuln.get("FixedVersion") or "").split(",")[0].strip(" >=<~^") or None
            findings.append(build_finding(
                tool=TOOL, tool_code=TOOL_CODE, tool_version=tool_version,
                ecosystem=purl_type(purl, result.get("Type", "?")), package=name,
                version=vuln.get("InstalledVersion", "?"), manifest=manifest,
                vuln_ids=[vuln.get("VulnerabilityID", ""), *(vuln.get("VendorIDs") or [])],
                title=vuln.get("Title"),
                severity=mapping.get(str(vuln.get("Severity", "")).upper(), mapping.get("default", "Medium")),
                cvss=_cvss(vuln), cwes=vuln.get("CweIDs") or [], fixed_version=fixed,
                references=[vuln.get("PrimaryURL"), *(vuln.get("References") or [])],
            ))
    return findings
