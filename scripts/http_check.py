"""Verificação passiva de cabeçalhos e cookies HTTP (ferramenta embutida do Athos).

Faz UMA requisição GET à URL aprovada, sem seguir redirecionamentos para outros endereços, e
avalia os cabeçalhos de segurança. Valores de cookies nunca são gravados: só nome e atributos.
Não testa TLS (versões e cifras) nem outras portas.

Uso (normalmente chamado pelo run_audit.py, depois da aprovação explícita):
    python scripts/http_check.py <url> --output resultado.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.authorization import is_local_host  # noqa: E402
from scripts.common import load_config, redact, utc_now, write_json  # noqa: E402

USER_AGENT = "Athos-Security-Audit/{version} (verificacao autorizada)"
TIMEOUT = 15
SENSITIVE_HEADERS = {"set-cookie", "authorization", "proxy-authorization", "www-authenticate"}
_VERSION_RE = re.compile(r"\d+(\.\d+)+")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # não segue: o destino pode estar fora do escopo
        return None


def fetch(url: str, timeout: int = TIMEOUT) -> tuple[int, list[tuple[str, str]]]:
    version = load_config("settings")["engine"]["version"]
    request = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT.format(version=version)})
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as resp:
            return resp.status, list(resp.headers.items())
    except urllib.error.HTTPError as exc:   # 3xx/4xx/5xx ainda trazem cabeçalhos
        return exc.code, list(exc.headers.items())


def parse_cookie(header_value: str) -> dict:
    """'sessao=VALOR; Path=/; HttpOnly' -> {'name': 'sessao', 'attributes': ['httponly', 'path']}"""
    first, *attrs = header_value.split(";")
    names = sorted({a.split("=", 1)[0].strip().lower() for a in attrs if a.strip()})
    return {"name": first.split("=", 1)[0].strip(), "attributes": names}


def evaluate(url: str, status: int, headers: list[tuple[str, str]]) -> dict:
    lower = {}
    for name, value in headers:
        lower.setdefault(name.lower(), []).append(value)
    get = lambda name: (lower.get(name) or [""])[0]   # noqa: E731
    https = url.lower().startswith("https://")
    host = urlsplit(url).hostname or ""
    cookies = [parse_cookie(v) for v in lower.get("set-cookie", [])]
    csp = get("content-security-policy").lower()

    def missing_attr(attr):
        return [c["name"] for c in cookies if attr not in c["attributes"]]

    checks = [
        ("plain_http", https, "" if https else "A URL usa HTTP sem criptografia."
         + (" Alvo local/laboratório." if is_local_host(host) else "")),
        ("hsts", not https or bool(get("strict-transport-security")), "Resposta HTTPS sem HSTS."),
        ("csp", bool(csp), "Resposta sem Content-Security-Policy."),
        ("clickjacking", "frame-ancestors" in csp or bool(get("x-frame-options")),
         "Sem X-Frame-Options e sem frame-ancestors na CSP."),
        ("x_content_type_options", get("x-content-type-options").strip().lower() == "nosniff",
         "X-Content-Type-Options diferente de 'nosniff' ou ausente."),
        ("referrer_policy", bool(get("referrer-policy")), "Resposta sem Referrer-Policy."),
        ("server_version", not _VERSION_RE.search(get("server")),
         f"Cabeçalho Server: '{get('server')}'."),
        ("x_powered_by", not get("x-powered-by"), f"Cabeçalho X-Powered-By: '{get('x-powered-by')}'."),
        ("cookie_secure", not missing_attr("secure"), f"Cookies sem Secure: {', '.join(missing_attr('secure'))}."),
        ("cookie_httponly", not missing_attr("httponly"),
         f"Cookies sem HttpOnly: {', '.join(missing_attr('httponly'))}."),
        ("cookie_samesite", not missing_attr("samesite"),
         f"Cookies sem SameSite: {', '.join(missing_attr('samesite'))}."),
    ]
    safe_headers = {name: value for name, value in headers if name.lower() not in SENSITIVE_HEADERS}
    return {
        "tool": "http-headers",
        "url": url,
        "checked_at": utc_now(),
        "status": status,
        "local_target": is_local_host(host),
        "headers": {k: redact(v) for k, v in safe_headers.items()},
        "cookies": cookies,
        "checks": [{"id": cid, "passed": bool(ok), "detail": "" if ok else redact(detail)}
                   for cid, ok, detail in checks],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verificação passiva de cabeçalhos HTTP do Athos")
    parser.add_argument("url")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        status, headers = fetch(args.url)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"Falha ao acessar {args.url}: {redact(str(exc))}", file=sys.stderr)
        return 2
    write_json(args.output, evaluate(args.url, status, headers))
    return 0


if __name__ == "__main__":
    sys.exit(main())
