"""Adaptador Gitleaks: detecção de segredos SEM revelar valores.

Proteções em camadas:
1. Gitleaks roda com --redact=100 (o arquivo bruto já sai mascarado).
2. A normalização ignora os campos Secret/Match: só usa regra, arquivo e linha.
3. A evidência passa por common.redact() antes de ir para o relatório.
"""
from __future__ import annotations

from pathlib import Path

from scripts.common import finding_id, redact, relative_to, sha256

TOOL = "gitleaks"
TOOL_CODE = "GL"
OPERATION = "secrets_scan"
CATEGORY = "secrets"

RECOMMENDATION = (
    "Considere a credencial comprometida: revogue/rotacione no provedor, remova do código e do "
    "histórico do git (ex.: git filter-repo) e passe a ler o valor de variável de ambiente ou "
    "cofre de segredos (Vault/OpenBao). Adicione o Gitleaks como pre-commit para evitar recorrência."
)
IMPACT = ("Quem tiver acesso ao repositório ou a um artefato gerado dele pode usar a credencial "
          "para acessar o serviço correspondente.")


def build_command(binary: str, target: Path, raw_path: Path, settings: dict) -> list[str]:
    cfg = settings.get("gitleaks", {})
    mode = cfg.get("mode", "dir")
    if mode not in ("dir", "git"):
        mode = "dir"
    redact_pct = max(int(cfg.get("redact", 100)), 100)  # nunca menos que 100%
    return [binary, mode, str(target), "--report-format", "json", "--report-path", str(raw_path),
            f"--redact={redact_pct}", "--no-banner", "--exit-code", "0", "--log-level", "error"]


def normalize(raw: list | None, target: Path, severity_cfg: dict, tool_version: str | None = None) -> list[dict]:
    severity = severity_cfg.get("tool_mapping", {}).get(TOOL, {}).get("default", "High")
    findings = []
    for item in raw or []:
        rule = item.get("RuleID") or "unknown-rule"
        description = item.get("Description") or rule
        file = relative_to(item.get("File") or "", target) or None
        line = item.get("StartLine")
        commit = item.get("Commit") or ""
        fp = sha256(f"{TOOL}|{rule}|{file}|{line}|{commit}")
        evidence = f"Regra '{rule}' detectou possível segredo ({description}). Valor ocultado."
        if commit:
            evidence += f" Commit: {commit[:12]}."
        findings.append({
            "id": finding_id(TOOL_CODE, fp),
            "title": f"Possível segredo exposto: {description}",
            "category": CATEGORY,
            "severity": severity,
            "cve": None,
            "cwe": ["CWE-798"],
            "cvss": None,
            "file": file,
            "location": {"start_line": line, "end_line": item.get("EndLine"), "endpoint": None},
            "evidence": redact(evidence),
            "impact": IMPACT,
            "recommendation": RECOMMENDATION,
            "tool": {"name": TOOL, "version": tool_version, "rule_id": rule},
            "status": "Open",
            "verification": "detected",
            "fingerprint": fp,
            "references": ["https://cwe.mitre.org/data/definitions/798.html"],
            "owasp": ["A07:2025 - Authentication Failures"],
        })
    return findings
