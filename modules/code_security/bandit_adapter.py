"""Adaptador Bandit: SAST específico para Python.

Complementa o Semgrep em projetos Python. Assim como o Semgrep, não substitui revisão manual.
"""
from __future__ import annotations

from pathlib import Path

from scripts.common import finding_id, redact, relative_to, sha256

TOOL = "bandit"
TOOL_CODE = "BD"
OPERATION = "sast"
CATEGORY = "code_security"


def build_command(binary: str, target: Path, raw_path: Path, settings: dict) -> list[str]:
    excluded = settings.get("scan", {}).get("exclude_dirs", [])
    cmd = [binary, "-r", str(target), "-f", "json", "-o", str(raw_path), "-q", "--exit-zero"]
    if excluded:
        cmd += ["-x", ",".join(f"*/{d}/*" for d in excluded)]
    return cmd


def sanitize_raw(raw: dict | None) -> dict | None:
    """Remove os trechos de código da saída bruta: podem conter segredos (ex.: B105)."""
    for item in (raw or {}).get("results", []):
        item.pop("code", None)
    return raw


def normalize(raw: dict | None, target: Path, severity_cfg: dict, tool_version: str | None = None) -> list[dict]:
    mapping = severity_cfg.get("tool_mapping", {}).get(TOOL, {})
    findings = []
    for item in (raw or {}).get("results", []):
        test_id = item.get("test_id", "B000")
        name = item.get("test_name", test_id)
        file = relative_to(item.get("filename", ""), target) or None
        line = item.get("line_number")
        lines = item.get("line_range") or [line]
        severity = str(item.get("issue_severity", "")).upper()
        confidence = str(item.get("issue_confidence", "")).upper()
        cwe = (item.get("issue_cwe") or {}).get("id")
        text = " ".join(str(item.get("issue_text", "")).split())
        fp = sha256(f"{TOOL}|{test_id}|{file}|{line}")
        findings.append({
            "id": finding_id(TOOL_CODE, fp),
            "title": f"{test_id} {name.replace('_', ' ')}",
            "category": CATEGORY,
            "severity": mapping.get(severity, mapping.get("default", "Medium")),
            "cve": None,
            "cwe": [f"CWE-{cwe}"] if cwe else [],
            "cvss": None,
            "file": file,
            "location": {"start_line": line, "end_line": max(lines) if lines[0] is not None else line,
                         "endpoint": None},
            # Sem o campo "code": o trecho pode conter dados sensíveis.
            "evidence": redact(f"Teste {test_id} (severidade {severity or 'N/A'}, "
                               f"confiança {confidence or 'N/A'}): {text}"),
            "impact": redact(text) or "Ver documentação do teste do Bandit.",
            "recommendation": "Revisar o trecho apontado e seguir a orientação da documentação do teste.",
            "tool": {"name": TOOL, "version": tool_version, "rule_id": test_id},
            "status": "Open",
            "verification": "detected",
            "fingerprint": fp,
            "references": [str(item["more_info"])] if item.get("more_info") else [],
            "owasp": [],
        })
    return findings
