"""Adaptador MobSF: análise ESTÁTICA de APK/IPA (scripts/mobsf_scan.py, Docker sem rede).

Operação `mobile_reversing` (aprovação explícita de uso único, por arquivo + SHA-256).
Seções aproveitadas do relatório: manifesto, Network Security Config/ATS, certificado, código
(regras do MobSF), proteções dos binários (.so/Mach-O), segredos (só nomes) e permissões perigosas.
Itens de severidade "info" só entram da análise de código (nas outras seções são observações,
como "o binário tem NX"); "secure", "good" e "suppressed" nunca entram.
"""
from __future__ import annotations

import sys
from pathlib import Path

from scripts.common import ENGINE_ROOT, redact, sha256

from modules.mobile_security.mobile import (MASVS_URL, build_finding, check_finding, full_component_name,
                                            masvs_from_mstg)

TOOL = "mobsf"
TOOL_CODE = "MOB"
OPERATION = "mobile_reversing"
CATEGORY = "mobile_security"
TARGET_KIND = "file"      # recebe o pacote aprovado (APK/IPA) em vez da pasta do projeto

# Só estes campos do relatório são guardados na saída bruta. Ficam de fora: strings, URLs, e-mails,
# domínios, Info.plist completo, lista de arquivos e logs (podem conter dados e segredos do app).
KEEP_FIELDS = {
    "version", "file_name", "app_name", "app_type", "size", "md5", "sha1", "sha256", "package_name",
    "bundle_id", "main_activity", "target_sdk", "min_sdk", "max_sdk", "version_name", "version_code",
    "app_version", "min_os_version", "exported_count", "permissions", "manifest_analysis",
    "network_security", "code_analysis", "binary_analysis", "ats_analysis", "macho_analysis",
    "dylib_analysis", "framework_analysis", "secrets",
}

MANIFEST_TO_CHECK = {
    "app_is_debuggable": "android_debuggable", "app_allowbackup": "android_allow_backup",
    "allowbackup_not_set": "android_allow_backup_unset", "clear_text_traffic": "android_cleartext",
    "vulnerable_os_version": "android_min_sdk", "vulnerable_os_version2": "android_min_sdk",
    "explicitly_exported": "android_exported_component",
    "exported_intent_filter_exists": "android_exported_component",
}
SECTION_MASVS = {"manifest": "MASVS-PLATFORM", "network": "MASVS-NETWORK", "certificate": "MASVS-RESILIENCE",
                 "binary": "MASVS-CODE", "secrets": "MASVS-CRYPTO", "permissions": "MASVS-PRIVACY"}
SECTION_LABEL = {"manifest": "manifesto", "network": "configuração de rede", "certificate": "certificado",
                 "binary": "binário", "code": "código"}


def build_command(binary: str, target, raw_path, settings: dict) -> list[str]:
    return [sys.executable, str(ENGINE_ROOT / "scripts" / "mobsf_scan.py"), str(target),
            "--output", str(raw_path), "--docker", binary]


def timeout(settings: dict) -> int:
    """Tempo limite da execução inteira: maior que os limites internos do mobsf_scan.py, para que
    ele sempre consiga remover o container antes de ser interrompido."""
    cfg = settings.get("mobsf", {})
    return int(cfg.get("start_timeout_seconds", 180)) + int(cfg.get("scan_timeout_seconds", 1800)) + 300


def tool_version(raw: dict | None) -> str | None:
    """Versão real do MobSF, lida do relatório (o check_tools só vê o Docker)."""
    return str((raw or {}).get("version") or "").lstrip("v") or None


def _secret_name(item) -> str | None:
    """'"api_key" : "VALOR"' -> 'api_key'. Sem nome, devolve None (o valor nunca é usado)."""
    text = str(item)
    if ":" not in text:
        return None
    return redact(text.split(":", 1)[0].strip().strip('"').strip())[:80] or None


def sanitize_raw(raw: dict | None) -> dict | None:
    if not isinstance(raw, dict):
        return raw
    clean = {k: v for k, v in raw.items() if k in KEEP_FIELDS}
    cert = raw.get("certificate_analysis") or {}
    clean["certificate_analysis"] = {k: cert[k] for k in ("certificate_findings", "certificate_summary") if k in cert}
    clean["secrets"] = [f'"{name}" : "[OCULTADO]"' for name in map(_secret_name, raw.get("secrets") or []) if name]
    clean["secrets_total"] = len(raw.get("secrets") or [])
    return clean


def _cwes(value) -> list[str]:
    text = str(value or "")
    return [text.split(":", 1)[0].strip()] if text.startswith("CWE-") else []


class _Builder:
    def __init__(self, raw: dict, target, severity_cfg: dict, version: str | None):
        self.mapping = severity_cfg.get("tool_mapping", {}).get(TOOL, {})
        self.version = version
        self.file = Path(target).as_posix() if target else raw.get("file_name")
        self.app_id = raw.get("package_name") or raw.get("bundle_id") or self.file or "?"
        self.findings: list[dict] = []

    def severity(self, native: str, allow_info: bool = False) -> str | None:
        native = str(native or "").lower()
        if native == "info" and not allow_info:
            return None
        return self.mapping.get(native)

    def check(self, check_id: str, rule: str, evidence: str, component: str | None = None) -> None:
        self.findings.append(check_finding(check_id, tool=TOOL, tool_code=TOOL_CODE, tool_version=self.version,
                                           app_id=self.app_id, component=component, file=self.file, line=None,
                                           evidence=evidence, rule_id=rule))

    def add(self, section: str, rule: str, title: str, severity: str, evidence: str, impact: str = "",
            cwes: list[str] | None = None, masvs: str | None = None, refs: list[str] | None = None) -> None:
        self.findings.append(build_finding(
            tool=TOOL, tool_code=TOOL_CODE, tool_version=self.version, key=f"mobsf:{section}:{rule}",
            app_id=self.app_id, title=title, severity=severity, cwes=cwes or [],
            masvs=masvs or SECTION_MASVS.get(section), file=self.file, line=None, evidence=evidence,
            impact=impact or title,
            recommendation=f"Revise o item de {SECTION_LABEL.get(section, section)} apontado pelo MobSF e "
                           "corrija conforme a referência do OWASP MASTG.",
            rule_id=rule, references=[*(refs or []), MASVS_URL]))


def _manifest(b: _Builder, raw: dict) -> None:
    for item in (raw.get("manifest_analysis") or {}).get("manifest_findings", []):
        severity = b.severity(item.get("severity"))
        if not severity:
            continue
        rule = str(item.get("rule") or "")
        title = str(item.get("title") or rule)
        check = MANIFEST_TO_CHECK.get(rule)
        component = item.get("component") or []
        if check == "android_exported_component":
            if len(component) < 2:
                check = None
            else:
                name = full_component_name(str(component[1]), raw.get("package_name"))
                b.check(check, rule, f"MobSF ({rule}): {title}", component=name)
                continue
        if check:
            b.check(check, rule, f"MobSF ({rule}): {title}")
            continue
        detail = " ".join(str(c) for c in component)
        b.add("manifest", f"{rule}:{sha256(detail)[:8]}" if detail else rule, title, severity,
              f"MobSF ({rule}): {title}", impact=str(item.get("description") or ""))


def _network(b: _Builder, raw: dict) -> None:
    for item in (raw.get("network_security") or {}).get("network_findings", []):
        severity = b.severity(item.get("severity"))
        if not severity:
            continue
        text = str(item.get("description") or "")
        scope = ", ".join(map(str, item.get("scope") or [])) or "*"
        evidence = f"MobSF (network_security): {text} Escopo: {scope}."
        if "clear text traffic" in text.lower():
            b.check("android_nsc_cleartext", "network_cleartext", evidence)
        elif "user installed certificates" in text.lower():
            b.check("android_nsc_user_certs", "network_user_certs", evidence)
        else:
            b.add("network", sha256(text + scope)[:12], text.rstrip("."), severity, evidence)


def _ats(b: _Builder, raw: dict) -> None:
    for item in (raw.get("ats_analysis") or {}).get("ats_findings", []):
        severity = b.severity(item.get("severity"))
        if not severity:
            continue
        issue = str(item.get("issue") or "")
        evidence = f"MobSF (ATS): {issue}. {item.get('description', '')}"
        lower = issue.lower()
        if "allowsarbitraryloads is allowed" in lower:
            b.check("ios_ats_arbitrary_loads", "ats_arbitrary_loads", evidence)
        elif "insecure webview load" in lower:
            b.check("ios_ats_web_content", "ats_web_content", evidence)
        elif lower.startswith("insecure communication to ") and lower.endswith(" is allowed"):
            domain = issue[len("Insecure communication to "):-len(" is allowed")].strip()
            b.check("ios_ats_insecure_domain", "ats_insecure_domain", evidence, component=domain)
        else:
            b.add("network", sha256(issue)[:12], issue, severity, evidence,
                  impact=str(item.get("description") or ""))


def _certificate(b: _Builder, raw: dict) -> None:
    for item in (raw.get("certificate_analysis") or {}).get("certificate_findings", []):
        if not isinstance(item, (list, tuple)) or len(item) < 3:
            continue
        native, description, title = item[0], str(item[1]), str(item[2])
        severity = b.severity(native)
        if severity:
            b.add("certificate", sha256(title)[:12], title, severity, f"MobSF (certificado): {description}",
                  impact=description)


def _code(b: _Builder, raw: dict) -> None:
    for rule, data in sorted(((raw.get("code_analysis") or {}).get("findings") or {}).items()):
        meta = data.get("metadata") or {}
        severity = b.severity(meta.get("severity"), allow_info=True)
        if not severity:
            continue
        files = data.get("files") or {}
        places = [f"{path} (linhas {lines})" for path, lines in sorted(files.items())]
        evidence = (f"MobSF {rule} em {len(files)} arquivo(s) decompilado(s): " + "; ".join(places[:5])
                    + (" ..." if len(places) > 5 else ""))
        if meta.get("masvs"):
            evidence += f". Controle MASVS v1: {meta['masvs']}"
        description = str(meta.get("description") or rule)
        b.add("code", rule, description, severity, evidence, impact=description, cwes=_cwes(meta.get("cwe")),
              masvs=masvs_from_mstg(meta.get("masvs")) or "MASVS-CODE",
              refs=[meta["ref"]] if str(meta.get("ref", "")).startswith("http") else None)


def _binaries(b: _Builder, raw: dict) -> None:
    """Proteções de binários (.so no Android; Mach-O, dylibs e frameworks no iOS)."""
    entries = []
    for key in ("binary_analysis", "dylib_analysis", "framework_analysis"):
        value = raw.get(key)
        if isinstance(value, list):
            entries.extend(value)
    if isinstance(raw.get("macho_analysis"), dict) and raw["macho_analysis"]:
        entries.append(raw["macho_analysis"])
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "binário")
        for prop, value in sorted(entry.items()):
            if isinstance(value, dict) and "severity" in value and "description" in value:
                severity = b.severity(value.get("severity"))
                if severity:
                    b.add("binary", f"{prop}:{name}", f"Binário {name}: verificação '{prop}' com falha", severity,
                          f"MobSF ({prop}) em {name}: {value['description']}", impact=str(value["description"]))
    # iOS: regras sobre o executável principal
    ios = raw.get("binary_analysis")
    if isinstance(ios, dict):
        for title, data in sorted((ios.get("findings") or {}).items()):
            severity = b.severity((data or {}).get("severity"))
            if severity:
                b.add("binary", sha256(title)[:12], str(title), severity,
                      f"MobSF (binário): {data.get('detailed_desc', '')}", cwes=_cwes(data.get("cwe")),
                      masvs=masvs_from_mstg(data.get("masvs")) or "MASVS-CODE")


def _secrets(b: _Builder, raw: dict) -> None:
    items = raw.get("secrets") or []
    if not items:
        return
    names = sorted({n for n in map(_secret_name, items) if n})
    total = raw.get("secrets_total", len(items))
    b.add("secrets", "possible_secrets", f"Possíveis segredos embutidos no app ({total})", b.mapping.get("warning", "Medium"),
          f"MobSF encontrou {total} possível(is) segredo(s); nomes: {', '.join(names[:10]) or '-'}. "
          "Os valores não são copiados para o relatório.",
          impact="Chaves e senhas dentro do pacote podem ser extraídas por qualquer pessoa que baixe o app.",
          cwes=["CWE-798"])


def _permissions(b: _Builder, raw: dict) -> None:
    perms = raw.get("permissions") or {}
    dangerous = sorted(p for p, d in perms.items() if isinstance(d, dict) and d.get("status") == "dangerous")
    if dangerous:
        b.add("permissions", "dangerous_permissions", f"App pede {len(dangerous)} permissão(ões) perigosa(s)",
              "Informational", "Permissões perigosas: " + ", ".join(dangerous[:15]),
              impact="Permissões perigosas dão acesso a dados pessoais; confirme que cada uma é necessária.")


def normalize(raw: dict | None, target, severity_cfg: dict, tool_version_: str | None = None) -> list[dict]:
    raw = raw or {}
    version = tool_version(raw) or (tool_version_ if tool_version_ != "via Docker" else None)
    builder = _Builder(raw, target, severity_cfg, version)
    for step in (_manifest, _network, _ats, _certificate, _code, _binaries, _secrets, _permissions):
        step(builder, raw)
    return builder.findings
