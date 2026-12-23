"""Adaptador Kubescape: manifestos Kubernetes e Helm do projeto (arquivos, não um cluster).

`--keep-local` garante que nada seja enviado à plataforma paga (ARMO). O Kubescape baixa as
regras (controles) públicas do GitHub a cada execução; os arquivos do projeto não saem da máquina.
Regras do catálogo do Athos (iac.CHECKS) usam a severidade do Athos; as demais, a do Kubescape.
"""
from __future__ import annotations

from pathlib import Path

from scripts.common import relative_to

from modules.infrastructure_security.iac import RULE_TO_CHECK, build_finding, merge_same_fingerprint

TOOL = "kubescape"
TOOL_CODE = "KSC"
OPERATION = "iac_scan"
CATEGORY = "infrastructure_security"
OK_EXIT_CODES = {0, 1}
DOCS = "https://hub.armosec.io/docs/{id}"


def build_command(binary: str, target, raw_path, settings: dict) -> list[str]:
    return [binary, "scan", str(target), "--format", "json", "--output", str(raw_path),
            "--keep-local", "--logger", "error"]


def sanitize_raw(raw: dict | None) -> dict | None:
    """Tira o manifesto completo dos recursos (resources[].object) e os valores das evidências
    (podem conter senhas de variáveis de ambiente, por exemplo). Guarda só os controles que falharam."""
    if not isinstance(raw, dict):
        return raw
    for res in raw.get("resources") or []:
        res.pop("object", None)
    summary = raw.get("summaryDetails") or {}
    summary.pop("frameworks", None)
    summary["controls"] = {cid: c for cid, c in (summary.get("controls") or {}).items()
                           if (c.get("status") or (c.get("statusInfo") or {}).get("status")) == "failed"}
    for result in raw.get("results") or []:
        result["controls"] = [c for c in result.get("controls") or []
                              if (c.get("status") or {}).get("status") == "failed"]
        for control in result["controls"]:
            for ev in control.get("evidence") or []:
                if isinstance(ev, dict):
                    ev.pop("value", None)
            for rule in control.get("rules") or []:
                rule.pop("controlConfigurations", None)
    return raw


def _files(raw: dict, target) -> dict[str, str]:
    """resourceID -> arquivo relativo ao projeto."""
    out = {}
    for res in raw.get("resources") or []:
        src = res.get("source") or {}
        rel = str(src.get("relativePath") or "")
        if not rel:
            continue
        absolute = Path(src.get("path") or ".") / rel
        out[res.get("resourceID")] = relative_to(absolute, Path(target)) if target else Path(rel).as_posix()
    return out


def normalize(raw: dict | None, target, severity_cfg: dict, tool_version: str | None = None) -> list[dict]:
    raw = raw or {}
    mapping = severity_cfg.get("tool_mapping", {}).get(TOOL, {})
    files = _files(raw, target)
    findings = []
    for result in raw.get("results") or []:
        file = files.get(result.get("resourceID")) or "?"
        workload = str(result.get("resourceID") or "").rsplit("/", 2)[-2:]
        for control in result.get("controls") or []:
            if (control.get("status") or {}).get("status") != "failed":
                continue
            cid = str(control.get("controlID") or "?")
            paths = sorted({str(e.get("path")) for e in control.get("evidence") or [] if isinstance(e, dict)
                            and e.get("path")})
            findings.append(build_finding(
                tool=TOOL, tool_code=TOOL_CODE, tool_version=tool_version, rule_id=cid, file=file,
                resource=None, line=None, end_line=None, title=str(control.get("name") or cid),
                severity=mapping.get(str(control.get("severity")), mapping.get("default", "Medium")),
                evidence=f"Kubescape {cid} '{control.get('name', '')}' em {'/'.join(workload)}"
                         + (f"; campos: {', '.join(paths[:5])}" if paths else ""),
                recommendation="Corrija conforme o controle do Kubescape indicado (veja a referência).",
                references=[DOCS.format(id=cid.lower())], check=RULE_TO_CHECK.get((TOOL, cid))))
    return merge_same_fingerprint(findings)
