"""Regras do modo Guided: decide se uma operação pode rodar."""
from __future__ import annotations

import ipaddress
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from scripts.common import load_config, load_yaml, utc_now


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

    _check_project(target, auth, today)
    if operation not in (auth.get("operations") or []):
        raise AuthorizationError(f"Operação '{operation}' não está no escopo aprovado.")


def _check_project(target: Path, auth: dict | None, today: date | None = None) -> None:
    """Autorização inicial do projeto: responsável, pasta-alvo e validade."""
    if not auth or auth.get("authorized") is not True:
        raise AuthorizationError("Projeto sem autorização inicial (authorized: true).")
    if not str(auth.get("approved_by", "")).strip():
        raise AuthorizationError("Autorização sem responsável (approved_by).")

    allowed = str((auth.get("project") or {}).get("target_path", "")).strip()
    if not allowed:
        raise AuthorizationError("Autorização sem pasta-alvo (project.target_path).")
    if not _is_inside(target, Path(allowed).expanduser()):
        raise AuthorizationError(f"Alvo {target} está fora da pasta autorizada {allowed}.")

    expires = str(auth.get("expires_at") or "").strip()
    if expires:
        if (today or date.today()) > date.fromisoformat(expires):
            raise AuthorizationError(f"Autorização expirada em {expires}.")


# --------------------------------------------------------------------------- #
# Aprovação explícita (DAST, testes de API): uma aprovação por execução.
# --------------------------------------------------------------------------- #
def is_local_host(host: str) -> bool:
    """localhost, loopback ou rede privada. Nomes de host comuns contam como externos."""
    host = (host or "").strip("[]").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


def _parse_url(url: str) -> tuple[str, str, int, str]:
    parts = urlsplit(str(url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise AuthorizationError(f"URL inválida (use http:// ou https://): {url!r}")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return parts.scheme, parts.hostname.lower(), port, parts.path.rstrip("/")


def url_in_scope(requested: str, approved: str) -> bool:
    r_scheme, r_host, r_port, r_path = _parse_url(requested)
    a_scheme, a_host, a_port, a_path = _parse_url(approved)
    same_origin = (r_scheme, r_host, r_port) == (a_scheme, a_host, a_port)
    return same_origin and (r_path == a_path or r_path.startswith(a_path + "/"))


def check_explicit(operation: str, target: Path, target_url: str | None, auth: dict | None,
                   policies: dict | None = None, today: date | None = None) -> dict:
    """Valida a aprovação explícita de `operation` para `target_url` e devolve a entrada aprovada.

    Regras: a operação precisa de nível "explicit"; o projeto precisa da autorização inicial;
    a entrada em `explicit_approvals` precisa cobrir a operação e a URL (mesma origem e caminho
    dentro do aprovado), ter responsável, validade (`expires_at`) e ainda não ter sido usada.
    Alvos fora de localhost/rede privada exigem `allow_external: true`.
    """
    policies = policies or load_config("policies")
    ops = policies.get("operations", {})
    if operation not in ops:
        raise AuthorizationError(f"Operação desconhecida na política: {operation}")
    level = ops[operation]["approval"]
    if level != "explicit":
        raise AuthorizationError(f"'{operation}' exige aprovação '{level}', que este engine não executa.")
    _check_project(target, auth, today)
    if not target_url:
        raise AuthorizationError(f"'{operation}' precisa da URL do alvo (--target-url).")
    _parse_url(target_url)

    entries = [a for a in auth.get("explicit_approvals") or [] if a.get("operation") == operation]
    if not entries:
        raise AuthorizationError(f"Sem aprovação explícita para '{operation}' (explicit_approvals).")
    in_scope = [a for a in entries if a.get("target_url") and url_in_scope(target_url, a["target_url"])]
    if not in_scope:
        raise AuthorizationError(f"URL {target_url} fora das aprovações de '{operation}'.")

    problems = []
    for entry in in_scope:
        expires = str(entry.get("expires_at") or "").strip()
        if entry.get("used_at"):
            problems.append(f"aprovação já usada em {entry['used_at']}; peça uma nova")
        elif not str(entry.get("approved_by", "")).strip():
            problems.append("aprovação sem responsável (approved_by)")
        elif not expires:
            problems.append("aprovação sem validade (expires_at)")
        elif (today or date.today()) > date.fromisoformat(expires):
            problems.append(f"aprovação expirada em {expires}")
        elif not is_local_host(_parse_url(target_url)[1]) and entry.get("allow_external") is not True:
            problems.append("alvo fora de localhost/rede privada exige allow_external: true")
        elif operation == "api_testing" and str(auth.get("environment", "local")) == "producao":
            problems.append("testes de API (geram muitas requisições) não rodam em produção")
        else:
            return entry
    raise AuthorizationError(f"'{operation}' bloqueada: {'; '.join(problems)}.")


def mark_explicit_used(entry: dict, auth: dict, auth_path: Path | None = None) -> None:
    """Marca a aprovação como usada (vale uma execução) e grava no arquivo de autorização."""
    entry["used_at"] = utc_now()
    if auth_path:
        Path(auth_path).write_text(yaml.safe_dump(auth, allow_unicode=True, sort_keys=False),
                                   encoding="utf-8")
