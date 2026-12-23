"""Adaptador OSV-Scanner (v2): bibliotecas com vulnerabilidades conhecidas (SCA).

Consulta o banco público OSV.dev, então precisa de internet. Lê os manifestos/lockfiles do
projeto (requirements.txt, package-lock.json, poetry.lock, go.mod, pom.xml...). Um achado por
grupo de aliases (ex.: CVE + GHSA + PYSEC da mesma falha viram um só).
"""
from __future__ import annotations

from pathlib import Path

from modules.dependency_security.sca import best_fix, build_finding, cvss_version, purl_type, \
    severity_from_score
from scripts.common import relative_to

TOOL = "osv-scanner"
TOOL_CODE = "OSV"
OPERATION = "dependency_scan"
CATEGORY = "dependency_security"
# 0 = sem vulnerabilidades, 1 = vulnerabilidades encontradas, 128 = nenhum manifesto encontrado
OK_EXIT_CODES = {0, 1, 128}


def build_command(binary: str, target: Path, raw_path: Path, settings: dict) -> list[str]:
    return [binary, "scan", "source", "--recursive", "--format", "json",
            "--output-file", str(raw_path), str(target)]


def _fixed_versions(vuln: dict, name: str, ecosystem: str) -> list[str]:
    out = []
    for aff in vuln.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("name", "").lower() != name.lower() or pkg.get("ecosystem") != ecosystem:
            continue
        for rng in aff.get("ranges", []):
            out += [ev["fixed"] for ev in rng.get("events", []) if ev.get("fixed")]
    return out


def _cvss(vulns: list[dict], score: float | None) -> tuple[dict | None, str]:
    """A OSV informa só a MAIOR nota entre as fontes. Só preenchemos `cvss` quando a versão
    dessa nota é inequívoca (um único tipo de vetor); senão a nota vai para a evidência."""
    vectors = {s["score"] for v in vulns for s in v.get("severity", []) if s.get("type", "").startswith("CVSS")}
    versions = {cvss_version(vec) for vec in vectors} - {None}
    if score is None:
        return None, ""
    if len(versions) == 1:
        version = versions.pop()
        vector = sorted(vec for vec in vectors if cvss_version(vec) == version)[0]
        return {"score": score, "version": version, "vector": vector}, ""
    return None, f"Maior nota CVSS entre as fontes: {score}."


def normalize(raw: dict | None, target: Path, severity_cfg: dict, tool_version: str | None = None) -> list[dict]:
    native = severity_cfg.get("tool_mapping", {}).get(TOOL, {})
    findings = []
    for result in (raw or {}).get("results", []):
        manifest = relative_to((result.get("source") or {}).get("path", ""), target) or None
        for entry in result.get("packages", []):
            pkg = entry.get("package", {})
            name, version, eco = pkg.get("name", "?"), pkg.get("version", "?"), pkg.get("ecosystem", "?")
            by_id = {v["id"]: v for v in entry.get("vulnerabilities", [])}
            groups = entry.get("groups") or [{"ids": [i], "aliases": [i]} for i in by_id]
            for group in groups:
                vulns = [by_id[i] for i in group.get("ids", []) if i in by_id]
                if not vulns:
                    continue
                try:
                    score = float(group.get("max_severity") or "")
                except ValueError:
                    score = None
                db_sev = str((vulns[0].get("database_specific") or {}).get("severity", "")).upper()
                severity = (severity_from_score(score, severity_cfg) or native.get(db_sev)
                            or native.get("default", "Medium"))
                cvss, note = _cvss(vulns, score)
                fixed = [f for v in vulns for f in _fixed_versions(v, name, eco)]
                findings.append(build_finding(
                    tool=TOOL, tool_code=TOOL_CODE, tool_version=tool_version,
                    ecosystem=purl_type(pkg.get("purl"), eco), package=name, version=version,
                    manifest=manifest,
                    vuln_ids=list(group.get("aliases") or []) + [v["id"] for v in vulns],
                    title=next((v.get("summary") for v in vulns if v.get("summary")), None),
                    severity=severity, cvss=cvss,
                    cwes=[c for v in vulns for c in (v.get("database_specific") or {}).get("cwe_ids", [])],
                    fixed_version=best_fix(version, fixed),
                    references=[f"https://osv.dev/vulnerability/{vulns[0]['id']}"]
                    + [r.get("url") for r in vulns[0].get("references", []) if r.get("type") == "ADVISORY"],
                    score_note=note,
                ))
    return findings
