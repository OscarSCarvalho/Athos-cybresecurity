"""Utilidades compartilhadas pelos scripts do Athos Cybersecurity Engine."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

ENGINE_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = ENGINE_ROOT / "config"
SCHEMAS_DIR = ENGINE_ROOT / "schemas"

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]


def load_yaml(path: Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def load_config(name: str) -> dict:
    """Carrega config/<name>.yaml."""
    return load_yaml(CONFIG_DIR / f"{name}.yaml")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "fixture", "fixtures", "example", "examples",
              "e2e", "cypress", "mock", "mocks", "testdata"}
_TEST_FILE = re.compile(r"\.(test|spec)\.[a-z0-9]+$|^test_[^/]*\.py$|_test\.(py|go)$", re.IGNORECASE)


def is_test_path(path: str | None) -> bool:
    """Arquivo de teste/exemplo? (pasta test/, fixtures/, e2e/... ou nome *.spec.ts, test_*.py)"""
    if not path:
        return False
    parts = str(path).replace("\\", "/").lower().split("/")
    return bool(_TEST_DIRS & set(parts[:-1])) or bool(_TEST_FILE.search(parts[-1]))


def slug(text: str) -> str:
    """Nome seguro para arquivo/pasta (ex.: "Meu App!" -> "meu-app")."""
    return re.sub(r"[^a-zA-Z0-9]+", "-", text).strip("-").lower()[:40] or "projeto"


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def finding_id(tool_code: str, fingerprint: str) -> str:
    return f"ATH-{tool_code.upper()}-{fingerprint[:10]}"


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)


def relative_to(path: str | Path, base: Path) -> str:
    """Caminho relativo com barras '/', também no Windows."""
    p = Path(path)
    try:
        p = p.resolve().relative_to(base.resolve())
    except (ValueError, OSError):
        pass
    return p.as_posix()


# --------------------------------------------------------------------------- #
# Proteção de segredos: nada que pareça credencial sai em relatório ou log.
# --------------------------------------------------------------------------- #
_REDACTION_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
     "[CHAVE PRIVADA OCULTADA]"),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "[AWS KEY OCULTADA]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[TOKEN GITHUB OCULTADO]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[JWT OCULTADO]"),
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)"
                r"(\s*[:=]\s*)(['\"]?)[^\s'\"]{4,}\3"),
     r"\1\2\3[OCULTADO]\3"),

]

_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}")


def _mask_long_token(match: re.Match) -> str:
    """Mascara tokens longos com cara de chave (mistura de maiúsculas, minúsculas e dígitos).
    Caminhos de arquivo (muitas barras) e identificadores comuns são preservados."""
    token = match.group(0)
    looks_random = (any(c.isdigit() for c in token) and any(c.isupper() for c in token)
                    and any(c.islower() for c in token))
    if looks_random and token.count("/") <= 2:
        return "[VALOR LONGO OCULTADO]"
    return token


def redact(text: str | None) -> str:
    """Mascara valores com aparência de segredo. Use em toda evidência/erro exibido."""
    if not text:
        return ""
    out = str(text)
    for pattern, repl in _REDACTION_PATTERNS:
        out = pattern.sub(repl, out)
    return _LONG_TOKEN.sub(_mask_long_token, out)


# --------------------------------------------------------------------------- #
# Validação de schemas
# --------------------------------------------------------------------------- #
def _schema_registry():
    from referencing import Registry, Resource

    registry = Registry()
    for file in SCHEMAS_DIR.glob("*.schema.json"):
        schema = json.loads(file.read_text(encoding="utf-8"))
        resource = Resource.from_contents(schema)
        registry = registry.with_resources([(schema["$id"], resource), (file.name, resource)])
    return registry


def validate(data: Any, schema_name: str) -> None:
    """Valida `data` contra schemas/<schema_name>.schema.json (levanta ValidationError)."""
    from jsonschema import Draft202012Validator

    schema = json.loads((SCHEMAS_DIR / f"{schema_name}.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema, registry=_schema_registry()).validate(data)


class AuditLogger:
    """Registra cada operação executada em audit-log.jsonl (rastreabilidade).
    Quem chama é responsável por passar mensagens de erro já mascaradas com redact()."""

    def __init__(self, path: Path | None):
        self.path = path
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: str, **details: Any) -> None:
        if not self.path:
            return
        entry = {"time": utc_now(), "event": event, **details}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
