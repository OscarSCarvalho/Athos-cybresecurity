"""Arquivos hostis no projeto auditado: o Athos lê conteúdo que não controla e não pode travar
nem ser enganado por ele."""
import time

from scripts import mobile_check

BILLION_LAUGHS = """<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
 <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
 <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
 <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
]>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="&lol6;">
  <application android:debuggable="true"/>
</manifest>
"""

XXE = """<?xml version="1.0"?>
<!DOCTYPE manifest [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="&xxe;">
  <application android:debuggable="true"/>
</manifest>
"""

PLIST_ENTITY = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist [<!ENTITY x "&#x41;">]>
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>&x;</string>
<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict></dict></plist>
"""


def _project(tmp_path, manifest=None, plist=None):
    if manifest:
        path = tmp_path / "app" / "src" / "main" / "AndroidManifest.xml"
        path.parent.mkdir(parents=True)
        path.write_text(manifest, encoding="utf-8")
    if plist:
        path = tmp_path / "ios" / "Info.plist"
        path.parent.mkdir(parents=True)
        path.write_text(plist, encoding="utf-8")
    return tmp_path


def test_bomba_de_entidades_e_recusada_rapido(tmp_path):
    project = _project(tmp_path, manifest=BILLION_LAUGHS)
    start = time.monotonic()
    result = mobile_check.scan(project)
    assert time.monotonic() - start < 5
    assert result["issues"] == []            # o arquivo é ignorado, não expandido


def test_entidade_externa_nao_e_lida(tmp_path):
    result = mobile_check.scan(_project(tmp_path, manifest=XXE))
    assert result["issues"] == [] and "root:" not in str(result)


def test_plist_com_entidade_e_ignorado(tmp_path):
    assert mobile_check.scan(_project(tmp_path, plist=PLIST_ENTITY))["issues"] == []


def test_manifesto_normal_continua_funcionando(tmp_path):
    normal = XXE.replace('<!DOCTYPE manifest [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n', "").replace("&xxe;", "com.ex")
    issues = mobile_check.scan(_project(tmp_path, manifest=normal))["issues"]
    assert any(i["id"] == "android_debuggable" for i in issues)
