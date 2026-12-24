"""Verificação embutida de configuração mobile (ferramenta do Athos, Python puro).

Lê o código-fonte do projeto, sem executar nada e sem decompilar pacotes:
- Android: AndroidManifest.xml (debuggable, allowBackup, usesCleartextTraffic, componentes
  exportados sem permissão, minSdk), o Network Security Config referenciado (HTTP permitido,
  certificados do usuário) e o minSdk do build.gradle do módulo;
- iOS: Info.plist (App Transport Security: NSAllowsArbitraryLoads, WebViews e exceções por domínio).

Olha os arquivos do código-fonte, não o manifesto final mesclado pelo build.

Uso (normalmente chamado pelo run_audit.py, operação sast):
    python scripts/mobile_check.py <pasta-do-projeto> --output resultado.json
"""
from __future__ import annotations

import argparse
import os
import plistlib
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from modules.mobile_security.mobile import full_component_name  # noqa: E402
from scripts.common import load_config, relative_to, utc_now, write_json  # noqa: E402

A = "{http://schemas.android.com/apk/res/android}"
COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")
EXTRA_EXCLUDES = {"Pods", "Carthage", "DerivedData", ".gradle", "intermediates"}
_GRADLE_ID_RE = re.compile(r"""\b(applicationId|namespace)\s*[=(]?\s*["']([\w.]+)["']""")
_GRADLE_MIN_SDK_RE = re.compile(r"\bminSdk(?:Version)?\s*[=(]?\s*(\d+)")


def _parse_xml(text: str) -> ET.Element:
    """XML do projeto auditado (conteúdo que não controlamos). Manifestos legítimos não declaram
    entidades; recusá-las evita o "billion laughs" e entidades externas (XXE)."""
    if "<!ENTITY" in text.upper():
        raise ET.ParseError("XML com declaração de entidade recusado")
    return ET.fromstring(text)


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _line_of(text: str, needle: str) -> int | None:
    for number, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return number
    return None


class Checker:
    def __init__(self, target: Path, min_sdk: int):
        self.target = target.resolve()
        self.min_sdk = min_sdk
        self.files: list[dict] = []
        self.issues: list[dict] = []

    def issue(self, check: str, path: Path, app_id: str | None, line: int | None, detail: str,
              component: str | None = None) -> None:
        self.issues.append({"id": check, "file": relative_to(path, self.target), "line": line,
                            "app_id": app_id or relative_to(path, self.target), "component": component,
                            "detail": detail})

    # ------------------------------------------------------------------ #
    def android(self, manifest: Path) -> None:
        text = _read(manifest)
        try:
            root = _parse_xml(text)
        except ET.ParseError:
            return
        if root.tag != "manifest":
            return
        module = manifest.parents[2] if len(manifest.parents) > 2 else manifest.parent
        gradle = next((module / n for n in ("build.gradle", "build.gradle.kts") if (module / n).is_file()), None)
        gradle_text = _read(gradle) if gradle else ""
        ids = dict(_GRADLE_ID_RE.findall(gradle_text))
        app_id = root.get("package") or ids.get("applicationId") or ids.get("namespace")
        self.files.append({"file": relative_to(manifest, self.target), "platform": "android", "app_id": app_id})

        app = root.find("application")
        launcher = app is not None and any(self._is_launcher(el) for el in app if el.tag in COMPONENTS)
        if app is not None:
            if app.get(A + "debuggable") == "true":
                self.issue("android_debuggable", manifest, app_id, _line_of(text, "android:debuggable"),
                           "android:debuggable=\"true\" no <application>.")
            backup = app.get(A + "allowBackup")
            if backup == "true":
                self.issue("android_allow_backup", manifest, app_id, _line_of(text, "android:allowBackup"),
                           "android:allowBackup=\"true\" no <application>.")
            elif backup is None and launcher:
                self.issue("android_allow_backup_unset", manifest, app_id, _line_of(text, "<application"),
                           "<application> sem android:allowBackup.")
            if app.get(A + "usesCleartextTraffic") == "true":
                self.issue("android_cleartext", manifest, app_id, _line_of(text, "android:usesCleartextTraffic"),
                           "android:usesCleartextTraffic=\"true\" no <application>.")
            nsc = app.get(A + "networkSecurityConfig") or ""
            if nsc.startswith("@xml/"):
                self.network_config(manifest.parent / "res" / "xml" / f"{nsc[5:]}.xml", app_id)
            for el in app:
                if el.tag in COMPONENTS:
                    self.component(el, manifest, text, app_id)

        uses_sdk = root.find("uses-sdk")
        min_sdk, where, line = None, manifest, None
        if uses_sdk is not None and (uses_sdk.get(A + "minSdkVersion") or "").isdigit():
            min_sdk, line = int(uses_sdk.get(A + "minSdkVersion")), _line_of(text, "minSdkVersion")
        elif gradle and _GRADLE_MIN_SDK_RE.search(gradle_text):
            min_sdk = int(_GRADLE_MIN_SDK_RE.search(gradle_text).group(1))
            where, line = gradle, _line_of(gradle_text, "minSdk")
        if min_sdk is not None and min_sdk < self.min_sdk:
            self.issue("android_min_sdk", where, app_id, line,
                       f"minSdk {min_sdk} (abaixo de {self.min_sdk}).")

    @staticmethod
    def _is_launcher(el: ET.Element) -> bool:
        for flt in el.findall("intent-filter"):
            actions = {a.get(A + "name") for a in flt.findall("action")}
            categories = {c.get(A + "name") for c in flt.findall("category")}
            if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in categories:
                return True
        return False

    def component(self, el: ET.Element, manifest: Path, text: str, app_id: str | None) -> None:
        exported = el.get(A + "exported")
        # Sem android:exported, um componente com intent-filter fica exportado (targetSdk < 31)
        is_exported = exported == "true" or (exported is None and el.find("intent-filter") is not None)
        protected = bool(el.get(A + "permission")) or (
            el.tag == "provider" and bool(el.get(A + "readPermission")) and bool(el.get(A + "writePermission")))
        if not is_exported or protected or self._is_launcher(el):
            return
        name = el.get(A + "name") or el.get(A + "targetActivity") or "?"
        full = full_component_name(name, app_id)
        how = "android:exported=\"true\"" if exported == "true" else "intent-filter sem android:exported"
        self.issue("android_exported_component", manifest, app_id, _line_of(text, f'"{name}"'),
                   f"<{el.tag}> {full} exportado ({how}) sem android:permission.", component=full)

    def network_config(self, path: Path, app_id: str | None) -> None:
        text = _read(path)
        try:
            root = _parse_xml(text)
        except ET.ParseError:
            return
        self.files.append({"file": relative_to(path, self.target), "platform": "android", "app_id": app_id})
        configs = [el for el in root.iter() if el.tag in ("base-config", "domain-config")]
        cleartext = [el.tag for el in configs if el.get("cleartextTrafficPermitted") == "true"]
        if cleartext:
            self.issue("android_nsc_cleartext", path, app_id, _line_of(text, 'cleartextTrafficPermitted="true"'),
                       f"cleartextTrafficPermitted=\"true\" em: {', '.join(sorted(set(cleartext)))}.")
        user = [el.tag for el in configs for c in el.iter("certificates") if c.get("src") == "user"]
        if user:
            self.issue("android_nsc_user_certs", path, app_id, _line_of(text, 'src="user"'),
                       f"<certificates src=\"user\"/> em: {', '.join(sorted(set(user)))} (fora de debug-overrides).")

    # ------------------------------------------------------------------ #
    def ios(self, path: Path) -> None:
        try:
            raw = path.read_bytes()
            if b"<!ENTITY" in raw.upper():            # mesma proteção do _parse_xml
                return
            data = plistlib.loads(raw)
        except (OSError, plistlib.InvalidFileException, ValueError, ET.ParseError):
            return
        if not isinstance(data, dict) or not ("CFBundleIdentifier" in data or "NSAppTransportSecurity" in data):
            return
        bundle = str(data.get("CFBundleIdentifier") or "")
        app_id = bundle if bundle and "$(" not in bundle else None   # $(PRODUCT_BUNDLE_IDENTIFIER) não resolvido
        self.files.append({"file": relative_to(path, self.target), "platform": "ios", "app_id": app_id})
        text = _read(path)
        ats = data.get("NSAppTransportSecurity") or {}
        if not isinstance(ats, dict):
            return
        if ats.get("NSAllowsArbitraryLoads") is True:
            self.issue("ios_ats_arbitrary_loads", path, app_id, _line_of(text, "NSAllowsArbitraryLoads<"),
                       "NSAllowsArbitraryLoads = true no NSAppTransportSecurity.")
        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            self.issue("ios_ats_web_content", path, app_id, _line_of(text, "NSAllowsArbitraryLoadsInWebContent"),
                       "NSAllowsArbitraryLoadsInWebContent = true no NSAppTransportSecurity.")
        for domain, cfg in sorted((ats.get("NSExceptionDomains") or {}).items()):
            if isinstance(cfg, dict) and cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True:
                self.issue("ios_ats_insecure_domain", path, app_id, _line_of(text, f"<key>{domain}</key>"),
                           f"NSExceptionAllowsInsecureHTTPLoads = true para {domain}.", component=domain)


def scan(target: Path, settings: dict | None = None) -> dict:
    settings = settings or load_config("settings")
    exclude = set(settings.get("scan", {}).get("exclude_dirs", [])) | EXTRA_EXCLUDES
    checker = Checker(Path(target), int(settings.get("mobile", {}).get("min_sdk_recommended", 29)))
    for dirpath, dirnames, filenames in os.walk(checker.target):
        dirnames[:] = sorted(d for d in dirnames if d not in exclude)
        for name in sorted(filenames):
            if name == "AndroidManifest.xml":
                checker.android(Path(dirpath) / name)
            elif name == "Info.plist":
                checker.ios(Path(dirpath) / name)
    return {"tool": "mobile-config", "target": str(checker.target), "checked_at": utc_now(),
            "files": checker.files, "issues": checker.issues}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verificação embutida de manifestos mobile do Athos")
    parser.add_argument("target", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if not args.target.is_dir():
        print(f"Pasta não encontrada: {args.target}", file=sys.stderr)
        return 2
    write_json(args.output, scan(args.target))
    return 0


if __name__ == "__main__":
    sys.exit(main())
