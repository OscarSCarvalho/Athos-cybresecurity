"""Regras do modo Guided: decide se uma operação pode rodar."""
from __future__ import annotations

from datetime import date
from pathlib import Path

import yaml

from scripts.common import load_config, load_yaml


class AuthorizationError(Exception):
    """Operação fora do escopo autorizado."""


def load_authorization(path: Path) -> dict:
    if not path.exists():
        raise AuthorizationError(f"Arquivo de autorização não encontrado: {path}")
    try:
        data = load_yaml(path)
    except yaml.YAMLError as exc:
        raise AuthorizationError(f"Arquivo de autorização inválido (YAML): {path}") from exc
    if not isinstance(data, dict):
        raise AuthorizationError(f"Arquivo de autorização inválido: {path}")
    return data


def _is_inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def check_operation(operation: str, target: Path, auth: dict | None,
                    policies: dict | None = None, today: date | None = None) -> None:
    """Levanta AuthorizationError se `operation` não puder rodar em `target`.

    Este script só executa operações de aprovação "automatic" ou "initial".
    Operações "explicit", "specific" e "never_automatic" nunca rodam por aqui
    nesta fase: precisam de fluxo próprio com aprovação a cada execução.
    """
    policies = policies or load_config("policies")
    ops = policies.get("operations", {})
    if operation not in ops:
        raise AuthorizationError(f"Operação desconhecida na política: {operation}")

    level = ops[operation]["approval"]
    if level == "automatic":
        return
    if level != "initial":
        raise AuthorizationError(
            f"'{operation}' exige aprovação '{level}' e não pode ser executada automaticamente.")

    if not auth or auth.get("authorized") is not True:
        raise AuthorizationError("Projeto sem autorização inicial (authorized: true).")
    if not str(auth.get("approved_by", "")).strip():
        raise AuthorizationError("Autorização sem responsável (approved_by).")
    if operation not in (auth.get("operations") or []):
        raise AuthorizationError(f"Operação '{operation}' não está no escopo aprovado.")

    allowed = str((auth.get("project") or {}).get("target_path", "")).strip()
    if not allowed:
        raise AuthorizationError("Autorização sem pasta-alvo (project.target_path).")
    if not _is_inside(target, Path(allowed).expanduser()):
        raise AuthorizationError(f"Alvo {target} está fora da pasta autorizada {allowed}.")

    expires = str(auth.get("expires_at") or "").strip()
    if expires:
        if (today or date.today()) > date.fromisoformat(expires):
            raise AuthorizationError(f"Autorização expirada em {expires}.")
