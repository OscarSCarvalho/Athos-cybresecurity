"""Roda o Semgrep CE (imagem Docker oficial) sobre a pasta do projeto, sem rede e só leitura.

Duas etapas, para que o código do projeto nunca fique num container com rede:
1. regras: um conjunto do registro público (ex.: `p/default`) é baixado pelo próprio Python, numa
   pasta temporária (a requisição não leva nada do projeto); um arquivo/pasta local é usado direto;
2. scan: container com `--network none`, projeto montado só leitura (`:ro`), regras só leitura,
   sem métricas e sem checagem de versão. Nunca usa login, token nem o motor pago (Semgrep Pro).

A saída leva também `athos_rules` (conjunto usado, SHA-256 e quantidade de regras) para a
auditoria ser reproduzível. Não baixa a imagem: se ela não existir, falha com a dica de
instalação (modo Guided). No Windows o Semgrep não roda direto; por isso a imagem Docker.

Uso (normalmente chamado pelo run_audit.py, operação sast):
    python scripts/semgrep_scan.py <pasta-do-projeto> --output resultado.json \\
        [--config p/default] [--docker docker]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import secrets
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.check_tools import docker_image_present  # noqa: E402
from scripts.common import load_config, redact, write_json  # noqa: E402

DEFAULT_IMAGE = "semgrep/semgrep:1.189.0"
REGISTRY_URL = "https://semgrep.dev/c/{}"
# Só nomes simples do registro (p/default, p/python, r/python.lang...): o valor nunca vira URL ou opção.
REGISTRY_RE = re.compile(r"^[pr]/[a-z0-9][a-z0-9._-]*$")
RULES_MOUNT = "athos_rules"          # o Semgrep usa o nome da pasta como prefixo do ID da regra
MAX_RULES_BYTES = 50 * 1024 * 1024


class SemgrepError(RuntimeError):
    pass


def download_rules(name: str, timeout: int = 120) -> bytes:
    """Baixa um conjunto de regras do registro público (sem login; só um GET com o nome do conjunto)."""
    request = urllib.request.Request(REGISTRY_URL.format(name), headers={"User-Agent": "athos-engine"})
    with urllib.request.urlopen(request, timeout=timeout) as resp:  # noqa: S310 (URL fixa, https)
        data = resp.read(MAX_RULES_BYTES + 1)
    if len(data) > MAX_RULES_BYTES:
        raise SemgrepError(f"Conjunto de regras '{name}' grande demais")
    return data


def _count_rules(data: bytes) -> int:
    try:
        parsed = yaml.safe_load(data)
    except yaml.YAMLError as exc:
        raise SemgrepError(f"Regras do Semgrep inválidas: {exc}") from exc
    rules = parsed.get("rules") if isinstance(parsed, dict) else None
    if not isinstance(rules, list):
        raise SemgrepError("Arquivo de regras do Semgrep sem a lista 'rules'")
    return len(rules)


def prepare_rules(config: str, workdir: Path, fetch=download_rules) -> tuple[Path, str, dict]:
    """Devolve (pasta a montar, caminho das regras dentro do container, informações das regras)."""
    config = str(config).strip()
    if REGISTRY_RE.match(config):
        data = fetch(config)
        rules_dir = Path(workdir) / RULES_MOUNT
        rules_dir.mkdir(parents=True, exist_ok=True)
        file = rules_dir / "rules.yml"
        file.write_bytes(data)
        info = {"config": config, "source": "registry", "sha256": hashlib.sha256(data).hexdigest(),
                "rules": _count_rules(data)}
        return rules_dir, f"/{RULES_MOUNT}/{file.name}", info
    path = Path(config)
    if path.is_file():
        data = path.read_bytes()
        info = {"config": path.name, "source": "local", "sha256": hashlib.sha256(data).hexdigest(),
                "rules": _count_rules(data)}
        return path.resolve().parent, f"/{RULES_MOUNT}/{path.name}", info
    if path.is_dir():
        return path.resolve(), f"/{RULES_MOUNT}", {"config": path.name, "source": "local", "sha256": None,
                                                  "rules": None}
    raise SemgrepError(f"Regras do Semgrep não encontradas: '{config}' (use um conjunto do registro, "
                       "como p/default, ou um arquivo/pasta local)")


def build_docker_command(docker: str, target: Path, rules_dir: Path, rules_in_container: str,
                         image: str, name: str) -> list[str]:
    return [docker, "run", "--rm", "--name", name, "--label", "athos=semgrep", "--network", "none",
            "-e", "SEMGREP_ENABLE_VERSION_CHECK=0", "-e", "SEMGREP_SEND_METRICS=off",
            "-v", f"{Path(target).resolve()}:/src:ro", "-v", f"{Path(rules_dir).resolve()}:/{RULES_MOUNT}:ro",
            "-w", "/src", image,
            "semgrep", "scan", "--config", rules_in_container, "--json", "--metrics", "off",
            "--disable-version-check", "--quiet", "."]


def _strip_prefix(rule_id: str) -> str:
    prefix = f"{RULES_MOUNT}."
    return rule_id[len(prefix):] if rule_id.startswith(prefix) else rule_id


def scan(target: Path, output: Path, config: str = "p/default", docker: str = "docker",
         image: str = DEFAULT_IMAGE, timeout: int = 900, fetch=download_rules) -> None:
    target = Path(target)
    # Conferir antes: o Docker cria uma pasta vazia quando o caminho montado não existe.
    if not target.is_dir():
        raise SemgrepError(f"Pasta não encontrada: {target}")
    if not docker_image_present(docker, image):
        raise SemgrepError(f"Imagem do Semgrep não encontrada. Instale com: docker pull {image}")
    name = f"athos-semgrep-{secrets.token_hex(4)}"
    with tempfile.TemporaryDirectory(prefix="athos-semgrep-") as tmp:
        rules_dir, rules_in_container, info = prepare_rules(config, Path(tmp), fetch)
        try:
            proc = subprocess.run(build_docker_command(docker, target, rules_dir, rules_in_container, image, name),
                                  capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=timeout, check=False)
        finally:
            subprocess.run([docker, "rm", "-f", name], capture_output=True, check=False, timeout=60)
    text = proc.stdout.strip()
    data = json.loads(text) if text.startswith("{") else None
    if not isinstance(data, dict) or "results" not in data:
        raise SemgrepError(f"Semgrep falhou (código {proc.returncode}): {redact(proc.stderr.strip()[-500:])}")
    for item in data.get("results", []):
        item["check_id"] = _strip_prefix(str(item.get("check_id", "")))
    data["athos_rules"] = info
    write_json(output, data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Semgrep CE em Docker, sem rede e só leitura")
    parser.add_argument("target", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--config", default=None, help="conjunto do registro (p/default) ou arquivo/pasta local")
    parser.add_argument("--docker", default="docker")
    args = parser.parse_args(argv)
    settings = load_config("settings")
    image = load_config("tools")["tools"].get("semgrep", {}).get("docker_image") or DEFAULT_IMAGE
    config = args.config or settings.get("semgrep", {}).get("config", "p/default")
    try:
        scan(args.target, args.output, config, args.docker, image,
             int(settings.get("scan", {}).get("tool_timeout_seconds", 900)) - 60)
    except (SemgrepError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(redact(str(exc)), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
