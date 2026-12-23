"""Roda o Checkov (imagem Docker oficial) sobre a pasta do projeto, sem rede e só leitura.

- `--network none`: nada do projeto sai da máquina (o Checkov só fala com a plataforma paga
  Prisma Cloud quando recebe uma chave de API, que o Athos nunca passa);
- a pasta do projeto é montada como somente leitura (`:ro`);
- `--skip-framework secrets`: segredos são trabalho do Gitleaks (evita duplicar e copiar valores);
- `--soft-fail`: sai com 0 mesmo havendo falhas (o resultado vai no JSON).

Não baixa a imagem: se ela não existir, falha com a dica de instalação (modo Guided).

Uso (normalmente chamado pelo run_audit.py, operação iac_scan):
    python scripts/checkov_scan.py <pasta-do-projeto> --output resultado.json [--docker docker]
"""
from __future__ import annotations

import argparse
import json
import re
import secrets
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.check_tools import docker_image_present  # noqa: E402
from scripts.common import load_config, redact, write_json  # noqa: E402

DEFAULT_IMAGE = "bridgecrew/checkov:latest"


class CheckovError(RuntimeError):
    pass


def build_docker_command(docker: str, target: Path, image: str, name: str, exclude_dirs: list[str]) -> list[str]:
    cmd = [docker, "run", "--rm", "--name", name, "--label", "athos=checkov", "--network", "none",
           "-v", f"{Path(target).resolve()}:/src:ro", image,
           "-d", "/src", "-o", "json", "--quiet", "--compact", "--soft-fail", "--skip-download",
           "--skip-framework", "secrets"]
    for d in exclude_dirs:
        cmd += ["--skip-path", re.escape(d)]
    return cmd


def scan(target: Path, output: Path, docker: str = "docker", image: str = DEFAULT_IMAGE,
         exclude_dirs: list[str] | None = None, timeout: int = 900) -> None:
    target = Path(target)
    if not target.is_dir():
        raise CheckovError(f"Pasta não encontrada: {target}")
    if not docker_image_present(docker, image):
        raise CheckovError(f"Imagem do Checkov não encontrada. Instale com: docker pull {image}")
    name = f"athos-checkov-{secrets.token_hex(4)}"
    try:
        proc = subprocess.run(build_docker_command(docker, target, image, name, exclude_dirs or []),
                              capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, check=False)
    finally:
        subprocess.run([docker, "rm", "-f", name], capture_output=True, check=False, timeout=60)
    if proc.returncode != 0:
        raise CheckovError(f"Checkov falhou: {redact(proc.stderr.strip()[-500:])}")
    text = proc.stdout.strip()
    data = json.loads(text) if text.startswith(("[", "{")) else []   # nada para analisar = lista vazia
    write_json(output, data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Checkov em Docker, sem rede e só leitura")
    parser.add_argument("target", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--docker", default="docker")
    args = parser.parse_args(argv)
    settings = load_config("settings")
    image = load_config("tools")["tools"].get("checkov", {}).get("docker_image") or DEFAULT_IMAGE
    try:
        scan(args.target, args.output, args.docker, image, settings.get("scan", {}).get("exclude_dirs", []),
             int(settings.get("scan", {}).get("tool_timeout_seconds", 900)) - 60)
    except (CheckovError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(redact(str(exc)), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
