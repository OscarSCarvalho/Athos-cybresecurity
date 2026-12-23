"""Verificação embutida de manifestos mobile e normalização do MobSF (saídas reais do laboratório)."""
import json
import plistlib

from conftest import ANDROID_LAB, IOS_LAB, LAB_SECRET, load_raw
from modules.mobile_security import mobsf_adapter as mobsf
from modules.mobile_security.mobile import full_component_name, masvs_from_mstg
from scripts import mobile_check
from scripts.common import load_config
from scripts.normalize_results import dedupe, normalize

SEVERITY = load_config("severity")
MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.exemplo.app">
  <uses-sdk android:minSdkVersion="{min_sdk}" />
  <application {app_attrs}>
    {components}
  </application>
</manifest>"""
LAUNCHER = """<activity android:name=".Main" android:exported="true"><intent-filter>
  <action android:name="android.intent.action.MAIN" /><category android:name="android.intent.category.LAUNCHER" />
</intent-filter></activity>"""


def _manifest(tmp_path, app_attrs='android:allowBackup="false"', components=LAUNCHER, min_sdk=29):
    path = tmp_path / "app" / "src" / "main" / "AndroidManifest.xml"
    path.parent.mkdir(parents=True)
    path.write_text(MANIFEST.format(app_attrs=app_attrs, components=components, min_sdk=min_sdk), encoding="utf-8")
    return mobile_check.scan(tmp_path)


def _ids(raw):
    return sorted((i["id"], i["component"]) for i in raw["issues"])


# --------------------------------------------------------------------------- #
# Verificação embutida
# --------------------------------------------------------------------------- #
def test_laboratorio_android():
    raw = mobile_check.scan(ANDROID_LAB)
    assert _ids(raw) == [
        ("android_allow_backup", None), ("android_cleartext", None), ("android_debuggable", None),
        ("android_exported_component", "com.athos.lab.AdminActivity"),
        ("android_exported_component", "com.athos.lab.NotesProvider"),
        ("android_exported_component", "com.athos.lab.SyncReceiver"),
        ("android_min_sdk", None), ("android_nsc_cleartext", None), ("android_nsc_user_certs", None)]
    by = {i["id"]: i for i in raw["issues"]}
    assert by["android_debuggable"]["file"] == "app/src/main/AndroidManifest.xml"
    assert by["android_debuggable"]["line"] == 10
    assert by["android_min_sdk"]["file"] == "app/build.gradle"                     # minSdk vem do gradle
    assert by["android_nsc_user_certs"]["file"] == "app/src/main/res/xml/network_security_config.xml"
    assert {i["app_id"] for i in raw["issues"]} == {"com.athos.lab"}
    assert LAB_SECRET not in json.dumps(raw)


def test_laboratorio_ios():
    raw = mobile_check.scan(IOS_LAB)
    assert _ids(raw) == [("ios_ats_arbitrary_loads", None), ("ios_ats_insecure_domain", "legado.athos.local"),
                         ("ios_ats_web_content", None)]
    assert raw["files"] == [{"file": "LabApp/Info.plist", "platform": "ios", "app_id": "com.athos.labios"}]


def test_manifesto_seguro_nao_gera_achados(tmp_path):
    components = LAUNCHER + """
      <service android:name=".Interno" android:exported="false" />
      <service android:name=".Protegido" android:exported="true" android:permission="com.exemplo.BIND" />
      <provider android:name=".Dados" android:authorities="x" android:exported="true"
                android:readPermission="com.exemplo.LER" android:writePermission="com.exemplo.ESCREVER" />"""
    assert _manifest(tmp_path, components=components)["issues"] == []


def test_intent_filter_sem_exported_conta_como_exportado(tmp_path):
    components = LAUNCHER + """<receiver android:name="com.outro.Receptor"><intent-filter>
      <action android:name="com.exemplo.ACAO" /></intent-filter></receiver>"""
    raw = _manifest(tmp_path, components=components)
    assert _ids(raw) == [("android_exported_component", "com.outro.Receptor")]
    assert "intent-filter sem android:exported" in raw["issues"][0]["detail"]


def test_allow_backup_ausente_so_em_app_com_launcher(tmp_path):
    assert _ids(_manifest(tmp_path / "a", app_attrs="")) == [("android_allow_backup_unset", None)]
    assert _manifest(tmp_path / "b", app_attrs="", components="")["issues"] == []      # biblioteca


def test_min_sdk_configuravel(tmp_path):
    raw = _manifest(tmp_path, min_sdk=26)
    assert _ids(raw) == [("android_min_sdk", None)] and raw["issues"][0]["detail"].startswith("minSdk 26")
    settings = {**load_config("settings"), "mobile": {"min_sdk_recommended": 24}}
    assert mobile_check.scan(tmp_path, settings)["issues"] == []


def test_info_plist_binario_e_bundle_nao_resolvido(tmp_path):
    data = {"CFBundleIdentifier": "$(PRODUCT_BUNDLE_IDENTIFIER)",
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}
    (tmp_path / "Info.plist").write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_BINARY))
    raw = mobile_check.scan(tmp_path)
    assert _ids(raw) == [("ios_ats_arbitrary_loads", None)]
    assert raw["issues"][0]["app_id"] == "Info.plist"                    # sem bundle id: o caminho


def test_arquivos_invalidos_e_pastas_de_dependencias_sao_ignorados(tmp_path):
    (tmp_path / "AndroidManifest.xml").write_text("<manifest", encoding="utf-8")
    (tmp_path / "Info.plist").write_text("não é plist", encoding="utf-8")
    pods = tmp_path / "Pods" / "Lib"
    pods.mkdir(parents=True)
    (pods / "Info.plist").write_bytes(plistlib.dumps({"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}))
    assert mobile_check.scan(tmp_path)["issues"] == []


def test_cli_mobile_check(tmp_path):
    out = tmp_path / "mc.json"
    assert mobile_check.main([str(IOS_LAB), "--output", str(out)]) == 0
    assert len(json.loads(out.read_text(encoding="utf-8"))["issues"]) == 3
    assert mobile_check.main([str(tmp_path / "nao-existe"), "--output", str(out)]) == 2


def test_normaliza_verificacao_embutida():
    findings = normalize("mobile-config", mobile_check.scan(ANDROID_LAB), ANDROID_LAB)
    by = {(f["tool"]["rule_id"], f["title"]): f for f in findings}
    assert len(findings) == 9
    debug = next(f for f in findings if f["tool"]["rule_id"] == "android_debuggable")
    assert debug["severity"] == "High" and debug["cwe"] == ["CWE-489"]
    assert debug["owasp"] == ["MASVS-RESILIENCE-4"] and debug["category"] == "mobile_security"
    assert debug["file"] == "app/src/main/AndroidManifest.xml" and debug["location"]["start_line"] == 10
    assert any(t.endswith("com.athos.lab.AdminActivity") for _, t in by)


# --------------------------------------------------------------------------- #
# MobSF (saídas reais do laboratório, já limpas)
# --------------------------------------------------------------------------- #
def test_mobsf_android_normaliza_para_schema():
    raw = load_raw("mobsf_android_report.json", ANDROID_LAB)
    findings = normalize("mobsf", raw, "release/lab-athos.apk")
    assert len(findings) == 21
    by = {f["tool"]["rule_id"]: f for f in findings}
    assert by["app_is_debuggable"]["title"] == 'App Android com android:debuggable="true"'   # catálogo Athos
    assert by["vulnerable_os_version"]["severity"] == "Low"
    assert by["android_aes_ecb"]["severity"] == "High" and by["android_aes_ecb"]["cwe"] == ["CWE-327"]
    assert by["android_aes_ecb"]["owasp"] == ["MASVS-CRYPTO"]                   # MSTG-CRYPTO-2 -> v2
    assert "MSTG-CRYPTO-2" in by["android_aes_ecb"]["evidence"]
    assert by["android_logging"]["severity"] == "Informational"
    assert by["possible_secrets"]["severity"] == "Medium" and "api_key" in by["possible_secrets"]["evidence"]
    assert by["dangerous_permissions"]["evidence"].endswith("android.permission.READ_CONTACTS")
    assert {f["file"] for f in findings} == {"release/lab-athos.apk"}
    assert all(f["tool"]["version"] == "4.7.2" for f in findings)
    titles = {f["title"] for f in findings}
    assert "Application signed with debug certificate" in titles
    assert not any("Signed Application" == t or "Network Security Configuration" in t for t in titles)  # "info"


def test_mobsf_e_verificacao_embutida_nao_duplicam():
    builtin = normalize("mobile-config", mobile_check.scan(ANDROID_LAB), ANDROID_LAB)
    package = normalize("mobsf", load_raw("mobsf_android_report.json", ANDROID_LAB), "release/lab-athos.apk")
    assert len(dedupe(builtin + package)) == 21                      # as 9 do código-fonte também no APK
    ios_builtin = normalize("mobile-config", mobile_check.scan(IOS_LAB), IOS_LAB)
    ios_package = normalize("mobsf", load_raw("mobsf_ios_report.json", IOS_LAB), "lab-athos.ipa")
    assert len(ios_package) == 4 and len(dedupe(ios_builtin + ios_package)) == 4


def test_mobsf_sanitize_remove_dados_sensiveis():
    raw = load_raw("mobsf_android_report.json", ANDROID_LAB)
    raw.update({"secrets": [f'"api_key" : "{LAB_SECRET}"', "AKIA-sem-nome"],
                "strings": {"strings_apk_res": [f'"api_key" : "{LAB_SECRET}"']},
                "urls": [{"urls": ["http://interno"]}], "logs": [{"status": "x"}],
                "certificate_analysis": {**raw["certificate_analysis"], "certificate_info": "Serial: 0x1"},
                "info_plist": "<plist/>"})
    clean = mobsf.sanitize_raw(raw)
    text = json.dumps(clean)
    assert LAB_SECRET not in text and "AKIA" not in text
    assert not {"strings", "urls", "logs", "info_plist", "appsec"} & set(clean)
    assert "certificate_info" not in clean["certificate_analysis"]
    assert clean["secrets"] == ['"api_key" : "[OCULTADO]"'] and clean["secrets_total"] == 2
    finding = next(f for f in normalize("mobsf", clean, "x.apk") if f["tool"]["rule_id"] == "possible_secrets")
    assert "(2)" in finding["title"] and LAB_SECRET not in json.dumps(finding)


def test_mobsf_protecoes_de_binarios():
    raw = {"package_name": "com.exemplo", "binary_analysis": [{
        "name": "lib/arm64-v8a/libnativo.so",
        "nx": {"is_nx": True, "severity": "info", "description": "NX ok"},
        "stack_canary": {"has_canary": False, "severity": "high", "description": "Sem stack canary"},
        "relro": {"relro": "Partial", "severity": "warning", "description": "RELRO parcial"}}]}
    findings = normalize("mobsf", raw, "app.apk")
    assert sorted((f["tool"]["rule_id"], f["severity"]) for f in findings) == [
        ("relro:lib/arm64-v8a/libnativo.so", "Medium"), ("stack_canary:lib/arm64-v8a/libnativo.so", "High")]


def test_mobsf_versao_e_tempo_limite():
    assert mobsf.tool_version({"version": "v4.7.2"}) == "4.7.2" and mobsf.tool_version(None) is None
    assert mobsf.timeout({"mobsf": {"start_timeout_seconds": 10, "scan_timeout_seconds": 20}}) == 330
    assert normalize("mobsf", None, "app.apk") == []


def test_mapeamentos_masvs_e_componentes():
    assert masvs_from_mstg("MSTG-CRYPTO-6") == "MASVS-CRYPTO"
    assert masvs_from_mstg("MSTG-ARCH-2") == "MASVS-CODE"
    assert masvs_from_mstg("") is None
    assert full_component_name(".Admin", "com.app") == "com.app.Admin"
    assert full_component_name("Admin", "com.app") == "com.app.Admin"
    assert full_component_name("org.lib.Servico", "com.app") == "org.lib.Servico"
