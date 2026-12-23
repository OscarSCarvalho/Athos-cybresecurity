"""Regras do modo Guided: decide se uma operação pode rodar."""
from __future__ import annotations

import hashlib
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


def _explicit_policy(operation: str, kind: str, policies: dict | None) -> None:
    ops = (policies or load_config("policies")).get("operations", {})
    if operation not in ops:
        raise AuthorizationError(f"Operação desconhecida na política: {operation}")
    level = ops[operation]["approval"]
    if level != "explicit":
        raise AuthorizationError(f"'{operation}' exige aprovação '{level}', que este engine não executa.")
    if ops[operation].get("target", "url") != kind:
        alvo = "um arquivo (--target-file)" if kind == "url" else "uma URL (--target-url)"
        raise AuthorizationError(f"'{operation}' tem como alvo {alvo}.")


def _first_valid(operation: str, entries: list[dict], today: date | None, extra) -> dict:
    """Primeira aprovação válida (responsável, validade, não usada e `extra(entry)` sem problema)."""
    problems = []
    for entry in entries:
        expires = str(entry.get("expires_at") or "").strip()
        if entry.get("used_at"):
            problems.append(f"aprovação já usada em {entry['used_at']}; peça uma nova")
        elif not str(entry.get("approved_by", "")).strip():
            problems.append("aprovação sem responsável (approved_by)")
        elif not expires:
            problems.append("aprovação sem validade (expires_at)")
        elif (today or date.today()) > date.fromisoformat(expires):
            problems.append(f"aprovação expirada em {expires}")
        else:
            problem = extra(entry)
            if not problem:
                return entry
            problems.append(problem)
    raise AuthorizationError(f"'{operation}' bloqueada: {'; '.join(problems)}.")


def check_explicit(operation: str, target: Path, target_url: str | None, auth: dict | None,
                   policies: dict | None = None, today: date | None = None) -> dict:
    """Valida a aprovação explícita de `operation` para `target_url` e devolve a entrada aprovada.

    Regras: a operação precisa de nível "explicit" com alvo URL; o projeto precisa da autorização
    inicial; a entrada em `explicit_approvals` precisa cobrir a operação e a URL (mesma origem e
    caminho dentro do aprovado), ter responsável, validade (`expires_at`) e ainda não ter sido usada.
    Alvos fora de localhost/rede privada exigem `allow_external: true`.
    """
    _explicit_policy(operation, "url", policies)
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

    def extra(entry: dict) -> str | None:
        if not is_local_host(_parse_url(target_url)[1]) and entry.get("allow_external") is not True:
            return "alvo fora de localhost/rede privada exige allow_external: true"
        if operation == "api_testing" and str(auth.get("environment", "local")) == "producao":
            return "testes de API (geram muitas requisições) não rodam em produção"
        return None

    return _first_valid(operation, in_scope, today, extra)


# --------------------------------------------------------------------------- #
# Aprovação explícita com alvo ARQUIVO (análise de APK/IPA): caminho + SHA-256, uso único.
# --------------------------------------------------------------------------- #
def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def resolve_target_file(target: Path, target_file: str | Path) -> Path:
    """Caminho do arquivo-alvo: absoluto ou relativo à pasta do projeto."""
    path = Path(str(target_file).strip()).expanduser()
    return (path if path.is_absolute() else Path(target) / path).resolve()


def check_explicit_file(operation: str, target: Path, target_file: str | Path | None, auth: dict | None,
                        policies: dict | None = None, today: date | None = None) -> dict:
    """Valida a aprovação explícita de `operation` para o arquivo `target_file` (ex.: um APK).

    Regras: a operação precisa de nível "explicit" com alvo arquivo; o projeto precisa da
    autorização inicial; o arquivo precisa existir dentro da pasta do projeto; a entrada em
    `explicit_approvals` precisa apontar o mesmo arquivo (`target_file`) com o mesmo `sha256`
    (um arquivo trocado depois da aprovação é bloqueado), ter responsável, validade e não ter
    sido usada.
    """
    _explicit_policy(operation, "file", policies)
    _check_project(target, auth, today)
    if not target_file:
        raise AuthorizationError(f"'{operation}' precisa do arquivo do alvo (--target-file).")
    path = resolve_target_file(target, target_file)
    if not _is_inside(path, Path(target)):
        raise AuthorizationError(f"Arquivo {path} está fora da pasta do projeto {target}.")
    if not path.is_file():
        raise AuthorizationError(f"Arquivo não encontrado: {path}")

    entries = [a for a in auth.get("explicit_approvals") or [] if a.get("operation") == operation]
    if not entries:
        raise AuthorizationError(f"Sem aprovação explícita para '{operation}' (explicit_approvals).")
    in_scope = [a for a in entries if a.get("target_file") and resolve_target_file(target, a["target_file"]) == path]
    if not in_scope:
        raise AuthorizationError(f"Arquivo {path.name} fora das aprovações de '{operation}'.")
    digest = file_sha256(path)

    def extra(entry: dict) -> str | None:
        approved = str(entry.get("sha256") or "").strip().lower()
        if not approved:
            return "aprovação sem sha256 do arquivo"
        if approved != digest:
            return "o SHA-256 do arquivo não confere com o aprovado (o arquivo mudou?)"
        return None

    return _first_valid(operation, in_scope, today, extra)


def mark_explicit_used(entry: dict, auth: dict, auth_path: Path | None = None) -> None:
    """Marca a aprovação como usada (vale uma execução) e grava no arquivo de autorização."""
    entry["used_at"] = utc_now()
    if auth_path:
        Path(auth_path).write_text(yaml.safe_dump(auth, allow_unicode=True, sort_keys=False),
                                   encoding="utf-8")
