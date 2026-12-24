"""Adaptador OWASP ZAP em modo PASSIVO (Automation Framework).

Plano gerado: spider (rastreia as páginas a partir da URL aprovada, só dentro dela) +
análise passiva das respostas + relatório JSON. NÃO há scan ativo (ataques): isso exige
aprovação "specific" e laboratório, fora desta fase.
"""
from __future__ import annotations

import re
import shutil
from pathlib import Path

import yaml

from modules.web_security.web import CHECKS, ZAP_TO_CHECK, build_finding, strip_html, urls_in

TOOL = "zap"
TOOL_CODE = "ZAP"
OPERATION = "dast"
# Modo automático do ZAP: 0 = ok, 1 = erro num job, 2 = só avisos (o relatório é válido).
OK_EXIT_CODES = {0, 2}
CATEGORY = "web_security"
TARGET_KIND = "url"

CONFIDENCE = {"1": "baixa", "2": "média", "3": "alta", "4": "confirmada"}
# Campos das instâncias que podem conter dados sensíveis (tokens, cookies, trechos de resposta)
_SENSITIVE_INSTANCE_FIELDS = ("evidence", "otherinfo", "attack", "requestHeader", "requestBody",
                              "responseHeader", "responseBody")


def build_plan(target: str, raw_path: Path, settings: dict) -> dict:
    cfg = settings.get("zap", {})
    return {
        "env": {
            "contexts": [{"name": "athos", "urls": [target],
                          "includePaths": [re.escape(target.rstrip("/")) + ".*"]}],
            "parameters": {"failOnError": True, "failOnWarning": False, "progressToStdout": False},
        },
        "jobs": [
            {"type": "passiveScan-config", "parameters": {"maxAlertsPerRule": 10, "scanOnlyInScope": True}},
            # Spider sem enviar formulários: por padrão o ZAP submete forms (POST), o que pode
            # alterar dados no alvo. Aqui ele só segue links (GET).
            {"type": "spider", "parameters": {"context": "athos",
                                              "maxDuration": int(cfg.get("spider_minutes", 2)),
                                              "processForm": False, "postForm": False}},
            {"type": "passiveScan-wait", "parameters": {"maxDuration": int(cfg.get("passive_wait_minutes", 5))}},
            {"type": "report", "parameters": {"template": "traditional-json",
                                              "reportDir": Path(raw_path).parent.as_posix(),
                                              "reportFile": Path(raw_path).name}},
        ],
    }


def build_command(binary: str, target: str, raw_path: Path, settings: dict) -> list[str]:
    """Grava o plano ao lado da saída bruta e devolve o comando do ZAP sem interface gráfica."""
    plan_path = Path(raw_path).with_name("zap-plan.yaml")
    plan_path.write_text(yaml.safe_dump(build_plan(target, raw_path, settings), sort_keys=False),
                         encoding="utf-8")
    args = ["-cmd", "-silent", "-autorun", str(plan_path)]
    if binary.lower().endswith(".bat"):
        # zap.bat só funciona com a pasta do ZAP como diretório atual: chamamos o .jar direto
        jars = sorted(Path(binary).parent.glob("zap-*.jar"))
        java = shutil.which("java") or "java"
        if jars:
            return [java, "-Xmx512m", "-jar", str(jars[-1]), *args]
    return [binary, *args]


def sanitize_raw(raw: dict | None) -> dict | None:
    for site in (raw or {}).get("site", []):
        for alert in site.get("alerts", []):
            for inst in alert.get("instances", []):
                for field in _SENSITIVE_INSTANCE_FIELDS:
                    inst.pop(field, None)
    return raw


def normalize(raw: dict | None, target: str, severity_cfg: dict, tool_version: str | None = None) -> list[dict]:
    mapping = severity_cfg.get("tool_mapping", {}).get(TOOL, {})
    version = tool_version or (raw or {}).get("@version")
    findings = []
    for site in (raw or {}).get("site", []):
        site_url = site.get("@name") or str(target)
        for alert in site.get("alerts", []):
            confidence = str(alert.get("confidence", ""))
            if confidence == "0":          # o próprio ZAP marcou como falso positivo
                continue
            ref = str(alert.get("alertRef") or alert.get("pluginid") or "?")
            check = ZAP_TO_CHECK.get(str(alert.get("pluginid")))
            uris = sorted({i.get("uri", "") for i in alert.get("instances", []) if i.get("uri")})
            cwe = str(alert.get("cweid", ""))
            title = alert.get("name") or alert.get("alert") or ref
            if check:
                title = CHECKS[check][0]
            evidence = (f"ZAP {ref} '{alert.get('name')}' ({alert.get('riskdesc', '')}, confiança "
                        f"{CONFIDENCE.get(confidence, confidence)}) em {len(uris)} URL(s): "
                        + ", ".join(uris[:5]) + (" ..." if len(uris) > 5 else ""))
            findings.append(build_finding(
                tool=TOOL, tool_code=TOOL_CODE, tool_version=version, category=CATEGORY,
                key=f"check:{check}" if check else f"zap:{ref}", target_url=site_url, title=title,
                severity=mapping.get(str(alert.get("riskcode")), mapping.get("default", "Medium")),
                cwes=[f"CWE-{cwe}"] if cwe.isdigit() and int(cwe) > 0 else [],
                endpoint=uris[0] if uris else site_url, evidence=evidence,
                impact=strip_html(alert.get("desc")), recommendation=strip_html(alert.get("solution")),
                rule_id=ref, references=urls_in(alert.get("reference")),
                owasp=["A02:2025 - Security Misconfiguration"] if check else [],
            ))
    return findings
