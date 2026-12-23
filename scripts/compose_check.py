"""Verificação embutida de docker-compose (ferramenta do Athos, Python puro).

Checkov e Trivy não analisam docker-compose. Esta verificação lê os arquivos do projeto
(docker-compose.yml, compose.yaml...) e aponta: serviço privilegiado, rede do servidor
(network_mode: host), socket do Docker montado, porta de banco de dados publicada em todas as
interfaces, senha escrita direto no arquivo e imagem sem versão fixa.

Valores de senhas nunca são gravados: só o nome da variável.

Uso (normalmente chamado pelo run_audit.py, operação iac_scan):
    python scripts/compose_check.py <pasta-do-projeto> --output resultado.json
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common import load_config, relative_to, utc_now, write_json  # noqa: E402

COMPOSE_NAMES = {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
DB_IMAGES = {"postgres": 5432, "mysql": 3306, "mariadb": 3306, "mongo": 27017, "redis": 6379,
             "elasticsearch": 9200, "mssql": 1433, "cassandra": 9042, "couchdb": 5984, "memcached": 11211}
SECRET_KEY_RE = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key)")
LOCAL_BINDS = ("127.0.0.1:", "localhost:", "[::1]:")


def _line_of(text: str, needle: str, start: int = 1) -> int | None:
    for number, line in enumerate(text.splitlines(), 1):
        if number >= start and needle in line:
            return number
    return None


def _db_name(image: str) -> str | None:
    repo = image.split("@")[0].rsplit(":", 1)[0] if ":" in image.split("/")[-1] else image.split("@")[0]
    name = repo.rsplit("/", 1)[-1].lower()
    return name if name in DB_IMAGES else None


def _published_on_all_interfaces(port) -> str | None:
    """'5432:5432' ou {'published': 5432} -> '5432'; '127.0.0.1:5432:5432' -> None."""
    if isinstance(port, dict):
        if not port.get("published") or str(port.get("host_ip", "")) in ("127.0.0.1", "localhost", "::1"):
            return None
        return str(port["published"])
    text = str(port)
    if ":" not in text or text.startswith(LOCAL_BINDS):
        return None
    return text


def _env_items(env) -> list[tuple[str, str | None]]:
    if isinstance(env, dict):
        return [(str(k), None if v is None else str(v)) for k, v in env.items()]
    items = []
    for entry in env or []:
        key, _, value = str(entry).partition("=")
        items.append((key, value if "=" in str(entry) else None))
    return items


def check_file(path: Path, target: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return []
    services = (data or {}).get("services") if isinstance(data, dict) else None
    if not isinstance(services, dict):
        return []
    rel = relative_to(path, target)
    issues = []

    def issue(check, service, detail, needle):
        start = _line_of(text, f"{service}:") or 1
        issues.append({"id": check, "file": rel, "service": service, "line": _line_of(text, needle, start) or start,
                       "detail": detail})

    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        if svc.get("privileged") is True:
            issue("compose_privileged", name, f"Serviço '{name}' com privileged: true.", "privileged")
        if str(svc.get("network_mode", "")) == "host":
            issue("compose_host_network", name, f"Serviço '{name}' com network_mode: host.", "network_mode")
        for vol in svc.get("volumes") or []:
            source = vol.get("source", "") if isinstance(vol, dict) else str(vol).split(":", 1)[0]
            if str(source).rstrip("/").endswith("docker.sock"):
                issue("compose_docker_socket", name, f"Serviço '{name}' monta {source}.", "docker.sock")
        image = str(svc.get("image") or "")
        if image and "@" not in image and (":" not in image.split("/")[-1] or image.endswith(":latest")):
            issue("compose_latest_tag", name, f"Serviço '{name}' usa a imagem '{image}' sem versão fixa.", "image:")
        db = _db_name(image) if image else None
        if db:
            exposed = [p for p in map(_published_on_all_interfaces, svc.get("ports") or []) if p]
            if exposed:
                issue("compose_db_port_exposed", name,
                      f"Banco '{db}' (serviço '{name}') publica {', '.join(exposed)} em todas as interfaces.",
                      "ports:")
        for key, value in _env_items(svc.get("environment")):
            literal = value not in (None, "") and not value.startswith("$")
            if literal and SECRET_KEY_RE.search(key) and not key.upper().endswith("_FILE"):
                issue("compose_plaintext_secret", name,
                      f"Serviço '{name}': a variável {key} tem o valor escrito no arquivo (valor não copiado).", key)
    return issues


def scan(target: Path, settings: dict | None = None) -> dict:
    settings = settings or load_config("settings")
    exclude = set(settings.get("scan", {}).get("exclude_dirs", []))
    target = Path(target).resolve()
    files, issues = [], []
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = sorted(d for d in dirnames if d not in exclude)
        for name in sorted(filenames):
            if name.lower() in COMPOSE_NAMES:
                path = Path(dirpath) / name
                files.append(relative_to(path, target))
                issues.extend(check_file(path, target))
    return {"tool": "compose-config", "target": str(target), "checked_at": utc_now(), "files": files,
            "issues": issues}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verificação embutida de docker-compose do Athos")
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
