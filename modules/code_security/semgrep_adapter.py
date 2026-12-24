"""Adaptador Semgrep CE: análise estática (SAST).

Roda pela imagem Docker oficial, sem rede e só leitura (scripts/semgrep_scan.py); as regras do
registro são baixadas antes, fora do container.

Limitação conhecida: o Semgrep CE tem cobertura limitada entre arquivos/funções.
Ausência de achados NÃO significa ausência de vulnerabilidades.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from scripts.common import ENGINE_ROOT, finding_id, redact, relative_to, sha256

TOOL = "semgrep"
TOOL_CODE = "SG"
OPERATION = "sast"
CATEGORY = "code_security"

_CWE_RE = re.compile(r"CWE-(\d+)")
_LEVELS = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


_KEEP_RESULT = ("check_id", "path", "start", "end")
_KEEP_EXTRA = ("message", "metadata", "severity", "engine_kind")


def build_command(binary: str, target: Path, raw_path: Path, settings: dict) -> list[str]:
    config = settings.get("semgrep", {}).get("config", "p/default")
    return [sys.executable, str(ENGINE_ROOT / "scripts" / "semgrep_scan.py"), str(target),
            "--output", str(raw_path), "--config", str(config), "--docker", binary]


def sanitize_raw(raw: dict | None) -> dict | None:
    """Guarda só o essencial. Ficam de fora extra.lines, extra.fix e metavars, que podem copiar
    trechos do código (com segredos, se houver), e os tempos de execução."""
    if not isinstance(raw, dict):
        return raw
    results = []
    for item in raw.get("results", []):
        extra = item.get("extra") or {}
        results.append({**{k: item.get(k) for k in _KEEP_RESULT},
                        "extra": {k: extra.get(k) for k in _KEEP_EXTRA if k in extra}})
    errors = [{"type": e.get("type"), "level": e.get("level"), "message": redact(str(e.get("message", "")))[:500],
               "path": e.get("path")} for e in raw.get("errors", []) if isinstance(e, dict)]
    return {"version": raw.get("version"), "athos_rules": raw.get("athos_rules"), "results": results,
            "errors": errors, "paths": raw.get("paths"),
            "skipped_rules": len(raw.get("skipped_rules") or [])}


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def tool_version(raw) -> str | None:
    version = raw.get("version") if isinstance(raw, dict) else None
    return str(version) if version else None


def normalize(raw: dict | None, target: Path, severity_cfg: dict, tool_version_: str | None = None) -> list[dict]:
    mapping = severity_cfg.get("tool_mapping", {}).get(TOOL, {})
    version = tool_version(raw) or tool_version_
    findings = []
    for item in (raw or {}).get("results", []):
        extra = item.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        rule = item.get("check_id", "unknown-rule")
        file = relative_to(item.get("path", ""), target) or None
        start = (item.get("start") or {}).get("line")
        end = (item.get("end") or {}).get("line")
        message = " ".join(str(extra.get("message", "")).split())
        native = str(extra.get("severity", "")).upper()
        cwes = sorted({f"CWE-{m}" for c in _as_list(meta.get("cwe")) for m in _CWE_RE.findall(str(c))})
        fp = sha256(f"{TOOL}|{rule}|{file}|{start}")
        short_rule = rule.rsplit(".", 1)[-1].replace("-", " ").strip() or rule
        findings.append({
            "id": finding_id(TOOL_CODE, fp),
            "title": short_rule[:1].upper() + short_rule[1:],
            "category": CATEGORY,
            "severity": mapping.get(native, mapping.get("default", "Medium")),
            "cve": None,
            "cwe": cwes,
            "cvss": None,
            "file": file,
            "location": {"start_line": start, "end_line": end, "endpoint": None},
            # Não copiamos o trecho de código: ele pode conter dados sensíveis.
            "evidence": redact(f"Regra '{rule}' (severidade nativa {native or 'N/A'}): {message}"),
            # no Semgrep, metadata.impact é um nível (LOW/MEDIUM/HIGH); a descrição está na mensagem
            "impact": redact(message if str(meta.get("impact") or "").upper() in _LEVELS | {""}
                             else str(meta["impact"])) or "Ver regra do Semgrep.",
            "recommendation": redact(str(meta.get("fix") or extra.get("fix") or
                                         "Revisar o trecho apontado e aplicar a correção indicada na regra.")),
            "tool": {"name": TOOL, "version": version, "rule_id": rule},
            "status": "Open",
            "verification": "detected",
            "fingerprint": fp,
            "references": [str(r) for r in _as_list(meta.get("references"))][:5],
            "owasp": [str(o) for o in _as_list(meta.get("owasp"))],
        })
    return findings
