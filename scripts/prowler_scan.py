"""Roda o Prowler (imagem Docker oficial) numa conta AWS, somente leitura.

- a pasta ~/.aws é montada como somente leitura (`:ro`) e o Prowler usa só o perfil aprovado,
  passado pelo nome (--profile). O Athos nunca abre nem copia o arquivo de credenciais;
- só as regiões e os serviços aprovados (--region / --services);
- nunca usa a correção automática (--fixer) nem a plataforma paga (Prowler Cloud/App): o comando
  não leva chave de API nem opção de envio;
- o container é apagado ao terminar (--rm + docker rm -f) e a saída vai para uma pasta temporária,
  da qual só o JSON (formato OCSF) é copiado.

Precisa de rede (consulta as APIs da AWS). Não baixa a imagem: se ela não existir, falha com a
dica de instalação (modo Guided). O Prowler não roda direto no Windows (nomes de arquivo maiores
que o limite de 260 caracteres), por isso a imagem Docker.

Uso (normalmente chamado pelo run_audit.py, operação cloud_audit, depois da aprovação explícita):
    python scripts/prowler_scan.py --profile athos-prowler --regions us-east-1 \\
        --services iam s3 --output resultado.json [--docker docker]
"""
from __future__ import annotations

import argparse
import json
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.authorization import NAME_RE, PROFILE_RE  # noqa: E402
from scripts.check_tools import docker_image_present  # noqa: E402
from scripts.common import load_config, redact, write_json  # noqa: E402

DEFAULT_IMAGE = "prowlercloud/prowler:5.55.0"
OUTPUT_NAME = "prowler"


class ProwlerError(RuntimeError):
    pass


def build_docker_command(docker: str, aws_dir: Path, out_dir: Path, image: str, name: str, profile: str,
                         regions: list[str], services: list[str]) -> list[str]:
    for value in [*regions, *services]:
        if not NAME_RE.match(value):
            raise ProwlerError(f"Valor inválido para o Prowler: {value!r}")
    if not PROFILE_RE.match(profile):
        raise ProwlerError(f"Nome de perfil inválido: {profile!r}")
    return [docker, "run", "--rm", "--name", name, "--label", "athos=prowler",
            "-v", f"{Path(aws_dir).resolve()}:/aws:ro",
            "-e", "AWS_CONFIG_FILE=/aws/config", "-e", "AWS_SHARED_CREDENTIALS_FILE=/aws/credentials",
            "-v", f"{Path(out_dir).resolve()}:/out", image,
            "aws", "--profile", profile, "--region", *regions, "--services", *services,
            "--output-formats", "json-ocsf", "--output-directory", "/out", "--output-filename", OUTPUT_NAME,
            "--no-banner", "--ignore-exit-code-3"]


def scan(profile: str, regions: list[str], services: list[str], output: Path, docker: str = "docker",
         image: str = DEFAULT_IMAGE, aws_dir: Path | None = None, timeout: int = 1800) -> None:
    aws_dir = Path(aws_dir or Path.home() / ".aws")
    if not aws_dir.is_dir():
        raise ProwlerError(f"Pasta de configuração da AWS não encontrada: {aws_dir} (rode aws configure)")
    if not docker_image_present(docker, image):
        raise ProwlerError(f"Imagem do Prowler não encontrada. Instale com: docker pull {image}")
    name = f"athos-prowler-{secrets.token_hex(4)}"
    tmp = Path(tempfile.mkdtemp(prefix="athos-prowler-"))
    try:
        cmd = build_docker_command(docker, aws_dir, tmp, image, name, profile, regions, services)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=timeout, check=False)
        finally:
            subprocess.run([docker, "rm", "-f", name], capture_output=True, check=False, timeout=60)
        found = sorted(tmp.rglob(f"{OUTPUT_NAME}.ocsf.json"))
        if proc.returncode != 0 or not found:
            detail = (proc.stderr or proc.stdout or "").strip()[-500:]
            raise ProwlerError(f"Prowler falhou (código {proc.returncode}): {redact(detail)}")
        text = found[0].read_text(encoding="utf-8").strip()
        write_json(output, json.loads(text) if text else [])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prowler em Docker, somente leitura, no perfil aprovado")
    parser.add_argument("--profile", required=True)
    parser.add_argument("--regions", nargs="+", required=True)
    parser.add_argument("--services", nargs="+", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--docker", default="docker")
    parser.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args(argv)
    image = load_config("tools")["tools"].get("prowler", {}).get("docker_image") or DEFAULT_IMAGE
    try:
        scan(args.profile, args.regions, args.services, args.output, args.docker, image, timeout=args.timeout)
    except (ProwlerError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(redact(str(exc)), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
