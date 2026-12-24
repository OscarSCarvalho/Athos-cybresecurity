"""Partes comuns dos adaptadores de SCA (OSV-Scanner e Trivy).

O fingerprint de uma vulnerabilidade de dependência NÃO depende da ferramenta: é
(ecossistema, pacote, arquivo de manifesto, ID da vulnerabilidade). Assim, quando OSV-Scanner
e Trivy apontam a mesma CVE no mesmo pacote, o dedupe do engine mantém um único achado.
"""
from __future__ import annotations

import re

from scripts.common import finding_id, redact, sha256

CATEGORY = "dependency_security"
OWASP = ["A03:2025 - Software Supply Chain Failures"]
IMPACT = ("Uma biblioteca usada pelo projeto tem vulnerabilidade conhecida e pública. O risco real "
          "depende de o código vulnerável ser alcançável pela aplicação.")

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CWE_RE = re.compile(r"^CWE-\d+$")


def pick_vuln_id(ids: list[str]) -> tuple[str, str | None]:
    """Escolhe o ID canônico (CVE > GHSA > primeiro) e devolve (id, cve)."""
    ids = [i for i in ids if i]
    cves = sorted(i for i in ids if _CVE_RE.match(i))
    if cves:
        return cves[0], cves[0]
    ghsas = sorted(i for i in ids if i.startswith("GHSA-"))
    return (ghsas[0] if ghsas else (ids[0] if ids else "UNKNOWN")), None


def purl_type(purl: str | None, fallback: str) -> str:
    """'pkg:pypi/pyyaml@5.3' -> 'pypi'. Normaliza o ecossistema entre ferramentas."""
    if purl and purl.startswith("pkg:") and "/" in purl:
        return purl[4:].split("/", 1)[0].lower()
    return {"pip": "pypi", "pipenv": "pypi", "poetry": "pypi", "yarn": "npm", "pnpm": "npm"}.get(
        fallback.lower(), fallback.lower())


def severity_from_score(score: float | None, severity_cfg: dict) -> str | None:
    if score is None:
        return None
    for level in sorted(severity_cfg.get("levels", []), key=lambda lvl: -lvl["cvss_min"]):
        if score >= level["cvss_min"]:
            return level["name"]
    return None


def cvss_version(vector: str | None) -> str | None:
    """'CVSS:3.1/AV:N/...' -> '3.1'. Vetores CVSS 2 (sem prefixo) não são usados."""
    if not vector or not vector.startswith("CVSS:"):
        return None
    version = vector[5:].split("/", 1)[0]
    return version if version in ("3.0", "3.1", "4.0") else None


def version_key(version: str) -> tuple:
    return tuple(int(n) for n in re.findall(r"\d+", version)[:4])


def best_fix(installed: str, fixed: list[str]) -> str | None:
    """Menor versão corrigida acima da instalada (comparação numérica simples)."""
    current = version_key(installed or "")
    candidates = sorted({f for f in fixed if f and version_key(f) > current}, key=version_key)
    return candidates[0] if candidates else None


def build_finding(*, tool: str, tool_code: str, tool_version: str | None, ecosystem: str,
                  package: str, version: str, manifest: str | None, vuln_ids: list[str],
                  title: str | None, severity: str, cvss: dict | None, cwes: list[str],
                  fixed_version: str | None, references: list[str], score_note: str = "") -> dict:
    vuln_id, cve = pick_vuln_id(vuln_ids)
    fp = sha256(f"dependency|{ecosystem}|{package.lower()}|{manifest}|{vuln_id}")
    aliases = ", ".join(sorted(set(vuln_ids)))
    evidence = f"{package} {version} ({ecosystem}) em {manifest or '-'}: {aliases}."
    if score_note:
        evidence += f" {score_note}"
    if fixed_version:
        recommendation = (f"Atualize {package} para a versão {fixed_version} ou superior e rode os "
                          "testes do projeto. Se for dependência indireta, atualize o pacote que a traz.")
    else:
        recommendation = ("Não há versão corrigida informada. Avalie trocar a biblioteca, remover o uso "
                          "da função afetada ou aplicar mitigação, e acompanhe o aviso de segurança.")
    return {
        "id": finding_id(tool_code, fp),
        "title": redact(f"{package} {version}: {title or vuln_id}")[:200],
        "category": CATEGORY,
        "severity": severity,
        "cve": cve,
        "cwe": sorted({c for c in cwes if _CWE_RE.match(c)}),
        "cvss": cvss,
        "file": manifest,
        "location": {"start_line": None, "end_line": None, "endpoint": None},
        "evidence": redact(evidence),
        "impact": IMPACT,
        "recommendation": recommendation,
        "tool": {"name": tool, "version": tool_version, "rule_id": vuln_id},
        "status": "Open",
        "verification": "detected",
        "fingerprint": fp,
        "references": [str(r) for r in references if r][:5],
        "owasp": list(OWASP),
        "package": {"ecosystem": ecosystem, "name": package, "version": version, "fixed_version": fixed_version},
    }
