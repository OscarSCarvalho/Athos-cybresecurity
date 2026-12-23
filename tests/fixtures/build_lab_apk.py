"""Compila o app Android de LABORATÓRIO (projects/vulnerable_android_app) em um APK assinado.

Usa só o Android SDK local (aapt2, d8, zipalign, apksigner) e um JDK com javac, sem Gradle e sem
internet. Assina com uma chave de depuração gerada na hora (falha proposital: certificado debug).

Uso manual:  python tests/fixtures/build_lab_apk.py [pasta-de-saída]
Nos testes:  build_lab_apk(tmp_path) devolve o caminho do APK ou levanta LabBuildUnavailable.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parent / "projects" / "vulnerable_android_app" / "app" / "src" / "main"
APK_NAME = "lab-athos.apk"
PACKAGE = "com.athos.lab"


class LabBuildUnavailable(RuntimeError):
    """Falta SDK, build-tools, plataforma ou javac nesta máquina."""


def _sdk_dir() -> Path:
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if os.environ.get(var):
            return Path(os.environ[var])
    return Path(os.environ.get("LOCALAPPDATA", "~")).expanduser() / "Android" / "Sdk"


def _latest(folder: Path, required: str) -> Path:
    found = sorted((p for p in folder.glob("*") if (p / required).exists()),
                   key=lambda p: [int(x) if x.isdigit() else 0 for x in p.name.replace("android-", "").split(".")])
    if not found:
        raise LabBuildUnavailable(f"Nada com {required} em {folder}")
    return found[-1]


def _tool(build_tools: Path, name: str) -> str:
    for candidate in (name, f"{name}.exe", f"{name}.bat"):
        if (build_tools / candidate).exists():
            return str(build_tools / candidate)
    raise LabBuildUnavailable(f"{name} não encontrado em {build_tools}")


def _run(cmd: list[str]) -> None:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Falhou: {' '.join(cmd[:3])}...\n{proc.stdout}\n{proc.stderr}")


def build_lab_apk(out_dir: Path) -> Path:
    sdk = _sdk_dir()
    build_tools = _latest(sdk / "build-tools", "zipalign.exe" if os.name == "nt" else "zipalign")
    android_jar = _latest(sdk / "platforms", "android.jar") / "android.jar"
    javac, keytool = shutil.which("javac"), shutil.which("keytool")
    if not javac or not keytool:
        raise LabBuildUnavailable("javac/keytool não encontrados (precisa de um JDK)")

    out_dir = Path(out_dir)
    work = out_dir / "lab-build"
    if work.exists():
        shutil.rmtree(work)
    classes, dex = work / "classes", work / "dex"
    for d in (classes, dex):
        d.mkdir(parents=True)

    aapt2 = _tool(build_tools, "aapt2")
    _run([aapt2, "compile", "--dir", str(PROJECT / "res"), "-o", str(work / "res.zip")])
    _run([aapt2, "link", "-I", str(android_jar), "--manifest", str(PROJECT / "AndroidManifest.xml"),
          "--min-sdk-version", "21", "--target-sdk-version", "34", "--version-code", "1",
          "--version-name", "1.0", "--java", str(work / "gen"), "-o", str(work / "base.apk"),
          str(work / "res.zip")])

    sources = [str(p) for p in (PROJECT / "java").rglob("*.java")] + \
              [str(p) for p in (work / "gen").rglob("*.java")]
    _run([javac, "-nowarn", "-source", "8", "-target", "8", "-bootclasspath", str(android_jar),
          "-d", str(classes), *sources])
    class_files = [str(p) for p in classes.rglob("*.class")]
    _run([_tool(build_tools, "d8"), "--lib", str(android_jar), "--min-api", "21", "--output", str(dex),
          *class_files])

    unsigned = work / "unsigned.apk"
    shutil.copy(work / "base.apk", unsigned)
    with zipfile.ZipFile(unsigned, "a") as apk:
        apk.write(dex / "classes.dex", "classes.dex")
    aligned = work / "aligned.apk"
    _run([_tool(build_tools, "zipalign"), "-f", "4", str(unsigned), str(aligned)])

    keystore = work / "debug.keystore"   # chave de depuração descartável (senha padrão do Android)
    _run([keytool, "-genkeypair", "-keystore", str(keystore), "-storepass", "android", "-keypass", "android",
          "-alias", "androiddebugkey", "-keyalg", "RSA", "-keysize", "2048", "-validity", "365",
          "-dname", "CN=Android Debug,O=Android,C=US"])
    apk_path = out_dir / APK_NAME
    _run([_tool(build_tools, "apksigner"), "sign", "--ks", str(keystore), "--ks-pass", "pass:android",
          "--v4-signing-enabled", "false", "--out", str(apk_path), str(aligned)])
    shutil.rmtree(work)
    return apk_path


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
    print(build_lab_apk(target))
