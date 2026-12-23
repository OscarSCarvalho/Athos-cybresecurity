"""Adaptador Prowler (auditoria de conta AWS, somente leitura).

Roda pela imagem Docker oficial (scripts/prowler_scan.py), só depois da aprovação explícita de uso
único da conta (operação cloud_audit, alvo "cloud"). Recebe em settings["runtime"]["approval"] o
perfil, as regiões e os serviços aprovados.

A saída é JSON no formato OCSF: uma entrada por verificação e recurso, com status PASS, FAIL ou
MANUAL. Só FAIL vira achado, com a mensagem do Prowler como título (ela descreve o problema; o
título da verificação descreve o estado desejado). O recurso (ARN) vai em location.endpoint, não
em `file`: não é um arquivo do projeto. Fingerprint por (provedor, recurso, região, verificação).
"""
from __future__ import annotations

import sys

from scripts.common import ENGINE_ROOT, finding_id, redact, sha256

TOOL = "prowler"
TOOL_CODE = "PRW"
OPERATION = "cloud_audit"
CATEGORY = "cloud_security"
TARGET_KIND = "cloud"

SCAN_TIMEOUT = 1800
STATUSES = ("PASS", "FAIL", "MANUAL")


def build_command(binary: str, target, raw_path, settings: dict) -> list[str]:
    approval = (settings.get("runtime") or {}).get("approval") or {}
    return [sys.executable, str(ENGINE_ROOT / "scripts" / "prowler_scan.py"),
            "--profile", str(approval["profile"]),
            "--regions", *[str(r) for r in approval["regions"]],
            "--services", *[str(s) for s in approval["services"]],
            "--output", str(raw_path), "--docker", binary, "--timeout", str(SCAN_TIMEOUT)]


def timeout(settings: dict) -> int:
    return SCAN_TIMEOUT + 120


def _items(raw) -> list[dict]:
    if isinstance(raw, dict):                    # saída já limpa
        return [i for i in raw.get("findings") or [] if isinstance(i, dict)]
    return [i for i in raw or [] if isinstance(i, dict)]


def tool_version(raw) -> str | None:
    if isinstance(raw, dict) and raw.get("version"):
        return str(raw["version"])
    for item in _items(raw):
        version = ((item.get("metadata") or {}).get("product") or {}).get("version")
        if version:
            return str(version)
    return None


def sanitize_raw(raw):
    """Guarda a contagem por status (total e por serviço), os IDs das verificações que passaram e,
    das falhas, só o necessário para o relatório. Ficam de fora resources[].data (a configuração
    completa de cada recurso), os recursos das verificações que passaram e os mapeamentos de
    compliance."""
    if isinstance(raw, dict):
        return raw
    items = _items(raw)
    summary = {status: sum(1 for i in items if i.get("status_code") == status) for status in STATUSES}
    by_service: dict[str, dict] = {}
    for i in items:
        service = str(((i.get("resources") or [{}])[0].get("group") or {}).get("name") or "?")
        counts = by_service.setdefault(service, dict.fromkeys(STATUSES, 0))
        if i.get("status_code") in counts:
            counts[i["status_code"]] += 1
    passed = sorted({str((i.get("metadata") or {}).get("event_code")) for i in items if i.get("status_code") == "PASS"})
    failed = []
    for i in items:
        if i.get("status_code") != "FAIL":
            continue
        info, meta = i.get("finding_info") or {}, i.get("metadata") or {}
        failed.append({
            "check_id": meta.get("event_code"),
            "title": info.get("title"),
            "severity": i.get("severity"),
            "message": redact(i.get("message") or i.get("status_detail") or ""),
            "risk": i.get("risk_details"),
            "remediation": {"desc": (i.get("remediation") or {}).get("desc"),
                            "references": (i.get("remediation") or {}).get("references") or []},
            "related_url": (i.get("unmapped") or {}).get("related_url"),
            "region": (i.get("cloud") or {}).get("region"),
            "provider": (i.get("cloud") or {}).get("provider"),
            "resources": [{"uid": r.get("uid"), "name": r.get("name"), "type": r.get("type"),
                           "region": r.get("region"), "service": (r.get("group") or {}).get("name")}
                          for r in i.get("resources") or []],
        })
    return {"tool": TOOL, "version": tool_version(raw), "summary": summary,
            "by_service": dict(sorted(by_service.items())), "passed_checks": passed, "findings": failed}


def normalize(raw, target, severity_cfg: dict, tool_version_: str | None = None) -> list[dict]:
    raw = sanitize_raw(raw)
    mapping = severity_cfg.get("tool_mapping", {}).get(TOOL, {})
    version = tool_version(raw) or tool_version_
    findings, seen = [], set()
    for f in _items(raw):
        check = str(f.get("check_id") or "?")
        resource = (f.get("resources") or [{}])[0]
        uid = str(resource.get("uid") or resource.get("name") or "-")
        region = str(resource.get("region") or f.get("region") or "global")
        name = str(resource.get("name") or uid)
        fp = sha256(f"cloud|{f.get('provider') or 'aws'}|{uid}|{name}|{region}|{check}")
        if fp in seen:
            continue
        seen.add(fp)
        severity = mapping.get(str(f.get("severity") or "").lower(), mapping.get("default", "Medium"))
        refs = [*((f.get("remediation") or {}).get("references") or []), f.get("related_url")]
        findings.append({
            "id": finding_id(TOOL_CODE, fp),
            "title": redact(str(f.get("message") or f.get("title") or check))[:200],
            "category": CATEGORY,
            "severity": severity,
            "cve": None,
            "cwe": [],
            "cvss": None,
            "file": None,
            "location": {"start_line": None, "end_line": None, "endpoint": uid},
            "evidence": redact(f"Prowler {check} ({f.get('severity')}): {f.get('title') or check}. "
                               f"Recurso {name} ({uid}) [{region}]."),
            "impact": redact(str(f.get("risk") or f.get("title") or check)),
            "recommendation": redact(str((f.get("remediation") or {}).get("desc") or "-")),
            "tool": {"name": TOOL, "version": version, "rule_id": check},
            "status": "Open",
            "verification": "detected",
            "fingerprint": fp,
            "references": list(dict.fromkeys(r for r in refs if r and str(r).startswith("http")))[:5],
            "owasp": ["A02:2025 - Security Misconfiguration"],
        })
    return findings
