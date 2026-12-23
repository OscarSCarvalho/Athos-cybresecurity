"""Partes comuns dos adaptadores mobile (verificação embutida de manifestos e MobSF).

Problemas de configuração têm um ID de verificação do Athos (ex.: "android_debuggable"). O
fingerprint usa (app, verificação), não a ferramenta: quando a verificação embutida (código-fonte)
e o MobSF (pacote APK/IPA) apontam a mesma falha no mesmo app, o dedupe mantém um único achado.
O "app" é o package name (Android) ou bundle id (iOS); sem ele, o caminho do arquivo.

Cada achado leva o controle do OWASP MASVS v2 (https://mas.owasp.org/MASVS/) no campo `owasp`.
"""
from __future__ import annotations

import re

from scripts.common import finding_id, redact, sha256

MASVS_URL = "https://mas.owasp.org/MASVS/"

# id -> título, severidade Athos, CWE, controle MASVS v2, impacto e recomendação
CHECKS = {
    "android_debuggable": {
        "title": "App Android com android:debuggable=\"true\"", "severity": "High", "cwe": "CWE-489",
        "masvs": "MASVS-RESILIENCE-4",
        "impact": "Qualquer pessoa com o aparelho pode anexar um depurador, ler a memória e alterar o "
                  "comportamento do app.",
        "recommendation": "Remova android:debuggable do manifesto; o build de release já o desliga.",
    },
    "android_allow_backup": {
        "title": "Backup dos dados do app habilitado (android:allowBackup=\"true\")", "severity": "Medium",
        "cwe": "CWE-530", "masvs": "MASVS-STORAGE-2",
        "impact": "Os dados privados do app podem ser copiados por backup (adb/nuvem) e restaurados em "
                  "outro aparelho.",
        "recommendation": "Use android:allowBackup=\"false\" ou regras de backup (dataExtractionRules / "
                          "fullBackupContent) que excluam dados sensíveis.",
    },
    "android_allow_backup_unset": {
        "title": "android:allowBackup não declarado (o padrão do Android é permitir backup)", "severity": "Low",
        "cwe": "CWE-530", "masvs": "MASVS-STORAGE-2",
        "impact": "Sem declaração, o Android permite backup dos dados do app.",
        "recommendation": "Declare android:allowBackup explicitamente e exclua dados sensíveis do backup.",
    },
    "android_cleartext": {
        "title": "Tráfego HTTP sem criptografia permitido (usesCleartextTraffic)", "severity": "Medium",
        "cwe": "CWE-319", "masvs": "MASVS-NETWORK-1",
        "impact": "Dados trafegam sem criptografia e podem ser lidos ou alterados na rede.",
        "recommendation": "Remova android:usesCleartextTraffic=\"true\" e use só HTTPS.",
    },
    "android_nsc_cleartext": {
        "title": "Network Security Config permite HTTP sem criptografia", "severity": "Medium",
        "cwe": "CWE-319", "masvs": "MASVS-NETWORK-1",
        "impact": "Dados trafegam sem criptografia e podem ser lidos ou alterados na rede.",
        "recommendation": "Use cleartextTrafficPermitted=\"false\" (só libere domínios de teste em debug-overrides).",
    },
    "android_nsc_user_certs": {
        "title": "App confia em certificados instalados pelo usuário", "severity": "Medium",
        "cwe": "CWE-295", "masvs": "MASVS-NETWORK-1",
        "impact": "Um certificado instalado no aparelho permite interceptar o tráfego HTTPS do app.",
        "recommendation": "Tire <certificates src=\"user\"/> da configuração de release (deixe só em "
                          "debug-overrides).",
    },
    "android_exported_component": {
        "title": "Componente Android exportado sem permissão", "severity": "Medium", "cwe": "CWE-926",
        "masvs": "MASVS-PLATFORM-1",
        "impact": "Qualquer app instalado no aparelho pode chamar o componente e acessar suas funções ou dados.",
        "recommendation": "Use android:exported=\"false\" ou proteja o componente com android:permission "
                          "(protectionLevel signature).",
    },
    "android_min_sdk": {
        "title": "minSdk permite instalar em versões do Android sem atualizações de segurança", "severity": "Low",
        "cwe": None, "masvs": "MASVS-CODE-1",
        "impact": "O app roda em versões do Android com falhas conhecidas e sem correção.",
        "recommendation": "Avalie subir o minSdk (o Android 10, API 29, é o mínimo sugerido pelo MobSF).",
    },
    "ios_ats_arbitrary_loads": {
        "title": "App Transport Security desligado (NSAllowsArbitraryLoads)", "severity": "Medium",
        "cwe": "CWE-319", "masvs": "MASVS-NETWORK-1",
        "impact": "O app aceita conexões HTTP sem criptografia e TLS fraco para qualquer domínio.",
        "recommendation": "Remova NSAllowsArbitraryLoads; use exceções por domínio só quando inevitável.",
    },
    "ios_ats_web_content": {
        "title": "App Transport Security desligado para WebViews (NSAllowsArbitraryLoadsInWebContent)",
        "severity": "Low", "cwe": "CWE-319", "masvs": "MASVS-NETWORK-1",
        "impact": "Conteúdo carregado em WebViews pode trafegar sem criptografia.",
        "recommendation": "Remova NSAllowsArbitraryLoadsInWebContent e carregue só conteúdo HTTPS.",
    },
    "ios_ats_insecure_domain": {
        "title": "Exceção do ATS permite HTTP para um domínio", "severity": "Low", "cwe": "CWE-319",
        "masvs": "MASVS-NETWORK-1",
        "impact": "O tráfego com o domínio pode ser lido ou alterado na rede.",
        "recommendation": "Migre o domínio para HTTPS e remova NSExceptionAllowsInsecureHTTPLoads.",
    },
}

_MSTG_RE = re.compile(r"MSTG-([A-Z]+)")
# MASVS v1 (MSTG-*) -> categoria do MASVS v2
_MSTG_TO_MASVS = {"STORAGE": "MASVS-STORAGE", "CRYPTO": "MASVS-CRYPTO", "AUTH": "MASVS-AUTH",
                  "NETWORK": "MASVS-NETWORK", "PLATFORM": "MASVS-PLATFORM", "CODE": "MASVS-CODE",
                  "ARCH": "MASVS-CODE", "RESILIENCE": "MASVS-RESILIENCE", "PRIVACY": "MASVS-PRIVACY"}


def masvs_from_mstg(value: str | None) -> str | None:
    """'MSTG-CRYPTO-6' (MASVS v1, usado pelo MobSF) -> 'MASVS-CRYPTO' (categoria do MASVS v2)."""
    match = _MSTG_RE.search(value or "")
    return _MSTG_TO_MASVS.get(match.group(1)) if match else None


def full_component_name(name: str, app_id: str | None) -> str:
    """'.AdminActivity' -> 'com.exemplo.AdminActivity' (como o Android resolve o nome)."""
    name = (name or "").strip()
    if app_id and name.startswith("."):
        return app_id + name
    if app_id and name and "." not in name:
        return f"{app_id}.{name}"
    return name


def build_finding(*, tool: str, tool_code: str, tool_version: str | None, key: str, app_id: str,
                  title: str, severity: str, cwes: list[str], masvs: str | None, file: str | None,
                  line: int | None, evidence: str, impact: str, recommendation: str, rule_id: str,
                  references: list[str] | None = None) -> dict:
    """`key` identifica a falha no app (ex.: "check:android_debuggable" ou "mobsf:code:android_md5")."""
    fp = sha256(f"mobile|{app_id}|{key}")
    return {
        "id": finding_id(tool_code, fp),
        "title": redact(title)[:200],
        "category": "mobile_security",
        "severity": severity,
        "cve": None,
        "cwe": sorted({c for c in cwes if c}),
        "cvss": None,
        "file": file,
        "location": {"start_line": line, "end_line": line, "endpoint": None},
        "evidence": redact(evidence),
        "impact": redact(impact) or "-",
        "recommendation": redact(recommendation) or "-",
        "tool": {"name": tool, "version": tool_version, "rule_id": rule_id},
        "status": "Open",
        "verification": "detected",
        "fingerprint": fp,
        "references": [r for r in (references or []) if r][:5],
        "owasp": [masvs] if masvs else [],
    }


def check_finding(check_id: str, *, tool: str, tool_code: str, tool_version: str | None, app_id: str,
                  component: str | None, file: str | None, line: int | None, evidence: str,
                  rule_id: str) -> dict:
    """Achado de uma verificação do catálogo CHECKS (mesmo texto e severidade em qualquer ferramenta)."""
    check = CHECKS[check_id]
    title = check["title"] + (f": {component}" if component else "")
    key = f"check:{check_id}" + (f":{component}" if component else "")
    return build_finding(tool=tool, tool_code=tool_code, tool_version=tool_version, key=key, app_id=app_id,
                         title=title, severity=check["severity"], cwes=[check["cwe"]], masvs=check["masvs"],
                         file=file, line=line, evidence=evidence, impact=check["impact"],
                         recommendation=check["recommendation"], rule_id=rule_id, references=[MASVS_URL])
