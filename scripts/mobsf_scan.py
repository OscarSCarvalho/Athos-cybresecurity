"""Análise ESTÁTICA de um APK/IPA com o MobSF em container Docker, sem rede.

Fluxo: sobe o container com `--network none` (nada sai da máquina e nenhuma porta é aberta no
host), copia o pacote para dentro dele, chama a API REST do MobSF por dentro do próprio container
(upload -> scan -> report_json), copia o relatório JSON para fora e remove o container. A chave da
API é aleatória, criada a cada execução, e só existe no ambiente do container.

Não baixa a imagem: se ela não existir, falha com a dica de instalação (modo Guided).

Uso (normalmente chamado pelo run_audit.py, depois da aprovação explícita):
    python scripts/mobsf_scan.py <app.apk|app.ipa> --output resultado.json [--docker docker]
"""
from __future__ import annotations

import argparse
import os
import secrets
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common import load_config, redact  # noqa: E402

DEFAULT_IMAGE = "opensecurity/mobile-security-framework-mobsf:latest"
SUPPORTED = {".apk", ".apks", ".xapk", ".aab", ".ipa"}
REPORT_IN_CONTAINER = "/tmp/athos-report.json"

# Cliente executado DENTRO do container (python3 do MobSF). Fala só com 127.0.0.1:8000.
CLIENT = r'''
import json, os, sys, time
import requests

BASE = "http://127.0.0.1:8000/api/v1"
HEAD = {"Authorization": os.environ["MOBSF_API_KEY"]}
FILE, OUT, WAIT = sys.argv[1], sys.argv[2], int(sys.argv[3])

deadline = time.time() + WAIT
while True:
    try:
        if requests.get(BASE + "/scans", headers=HEAD, timeout=5).status_code == 200:
            break
    except requests.RequestException:
        pass
    if time.time() > deadline:
        sys.exit("MobSF não ficou pronto a tempo")
    time.sleep(2)

with open(FILE, "rb") as fh:
    up = requests.post(BASE + "/upload", headers=HEAD,
                       files={"file": (os.path.basename(FILE), fh, "application/octet-stream")}, timeout=300)
if up.status_code != 200:
    sys.exit("upload falhou: HTTP %s %s" % (up.status_code, up.text[:300]))
digest = up.json()["hash"]
scan = requests.post(BASE + "/scan", headers=HEAD, data={"hash": digest}, timeout=3000)
if scan.status_code != 200:
    sys.exit("scan falhou: HTTP %s %s" % (scan.status_code, scan.text[:300]))
report = requests.post(BASE + "/report_json", headers=HEAD, data={"hash": digest}, timeout=300)
if report.status_code != 200:
    sys.exit("report_json falhou: HTTP %s %s" % (report.status_code, report.text[:300]))
with open(OUT, "w", encoding="utf-8") as fh:
    json.dump(report.json(), fh)
'''


class MobSFError(RuntimeError):
    pass


def _docker(docker: str, *args: str, timeout: int = 120, env: dict | None = None,
            stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([docker, *args], capture_output=True, text=True, timeout=timeout,
                          check=False, env=env, input=stdin, encoding="utf-8", errors="replace")


def image_available(docker: str, image: str) -> bool:
    try:
        return _docker(docker, "image", "inspect", image, timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def scan(package: Path, output: Path, docker: str = "docker", image: str = DEFAULT_IMAGE,
         start_timeout: int = 180, scan_timeout: int = 1800) -> None:
    package = Path(package).resolve()
    if not package.is_file():
        raise MobSFError(f"Arquivo não encontrado: {package}")
    if package.suffix.lower() not in SUPPORTED:
        raise MobSFError(f"Formato não suportado pelo MobSF: {package.suffix} (use {', '.join(sorted(SUPPORTED))})")
    if not image_available(docker, image):
        raise MobSFError(f"Imagem do MobSF não encontrada. Instale com: docker pull {image}")

    name = f"athos-mobsf-{secrets.token_hex(4)}"
    env = {**os.environ, "MOBSF_API_KEY": secrets.token_hex(32)}
    inside = f"/tmp/athos-app{package.suffix.lower()}"
    started = _docker(docker, "run", "-d", "--rm", "--name", name, "--label", "athos=mobsf", "--network", "none",
                      "-e", "MOBSF_API_KEY", "-e", "MOBSF_DOMAIN_MALWARE_SCAN=0", image, env=env)
    if started.returncode != 0:
        raise MobSFError(f"Falha ao iniciar o container do MobSF: {started.stderr.strip()[-300:]}")
    try:
        copied = _docker(docker, "cp", str(package), f"{name}:{inside}")
        if copied.returncode != 0:
            raise MobSFError(f"Falha ao copiar o pacote para o container: {copied.stderr.strip()[-300:]}")
        client = _docker(docker, "exec", "-i", name, "python3", "-", inside, REPORT_IN_CONTAINER,
                         str(start_timeout), stdin=CLIENT, timeout=start_timeout + scan_timeout + 60)
        if client.returncode != 0:
            raise MobSFError(f"MobSF falhou: {redact(client.stderr.strip()[-500:])}")
        output.parent.mkdir(parents=True, exist_ok=True)
        fetched = _docker(docker, "cp", f"{name}:{REPORT_IN_CONTAINER}", str(output))
        if fetched.returncode != 0:
            raise MobSFError(f"Falha ao copiar o relatório do container: {fetched.stderr.strip()[-300:]}")
    finally:
        _docker(docker, "rm", "-f", name, timeout=120)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Análise estática com MobSF (Docker, sem rede)")
    parser.add_argument("package", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--docker", default="docker")
    args = parser.parse_args(argv)
    cfg = load_config("settings").get("mobsf", {})
    image = load_config("tools")["tools"].get("mobsf", {}).get("docker_image") or DEFAULT_IMAGE
    try:
        scan(args.package, args.output, args.docker, image,
             int(cfg.get("start_timeout_seconds", 180)), int(cfg.get("scan_timeout_seconds", 1800)))
    except (MobSFError, OSError, subprocess.TimeoutExpired) as exc:
        print(redact(str(exc)), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
