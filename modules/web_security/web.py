"""Partes comuns dos adaptadores web (verificação de cabeçalhos, ZAP e Schemathesis).

Problemas de configuração HTTP têm um ID de verificação do Athos (ex.: "csp"). O fingerprint
usa (origem, verificação), não a ferramenta: quando o ZAP e a verificação de cabeçalhos
apontam a mesma falha no mesmo site, o dedupe do engine mantém um único achado.
"""
from __future__ import annotations

import html
import re
from urllib.parse import urlsplit

from scripts.common import finding_id, redact, sha256

# id -> (título, severidade, CWE, ID do alerta equivalente no ZAP, recomendação)
CHECKS = {
    "plain_http": ("Site sem HTTPS", "Medium", "CWE-319", None,
                   "Sirva o site só por HTTPS e redirecione HTTP para HTTPS."),
    "hsts": ("Cabeçalho Strict-Transport-Security (HSTS) ausente", "Low", "CWE-319", "10035",
             "Envie 'Strict-Transport-Security: max-age=31536000; includeSubDomains' nas respostas HTTPS."),
    "csp": ("Content-Security-Policy (CSP) ausente", "Medium", "CWE-693", "10038",
            "Defina uma Content-Security-Policy restritiva (comece por default-src 'self')."),
    "clickjacking": ("Proteção contra clickjacking ausente", "Medium", "CWE-1021", "10020",
                     "Envie 'Content-Security-Policy: frame-ancestors 'self'' (ou X-Frame-Options: DENY)."),
    "x_content_type_options": ("X-Content-Type-Options ausente", "Low", "CWE-693", "10021",
                               "Envie 'X-Content-Type-Options: nosniff' em todas as respostas."),
    "referrer_policy": ("Referrer-Policy ausente", "Low", "CWE-200", None,
                        "Envie 'Referrer-Policy: strict-origin-when-cross-origin' (ou mais restritiva)."),
    "server_version": ("Servidor expõe a versão no cabeçalho Server", "Low", "CWE-497", "10036",
                       "Remova a versão do cabeçalho Server na configuração do servidor/proxy."),
    "x_powered_by": ("Cabeçalho X-Powered-By expõe a tecnologia", "Low", "CWE-497", "10037",
                     "Remova o cabeçalho X-Powered-By (ex.: app.disable('x-powered-by') no Express)."),
    "cookie_secure": ("Cookie sem o atributo Secure", "Low", "CWE-614", "10011",
                      "Marque os cookies de sessão com Secure (só trafegam por HTTPS)."),
    "cookie_httponly": ("Cookie sem o atributo HttpOnly", "Low", "CWE-1004", "10010",
                        "Marque os cookies de sessão com HttpOnly (JavaScript não consegue lê-los)."),
    "cookie_samesite": ("Cookie sem o atributo SameSite", "Low", "CWE-1275", "10054",
                        "Defina SameSite=Lax (ou Strict) nos cookies de sessão."),
}
ZAP_TO_CHECK = {zap_id: check for check, (*_, zap_id, _rec) in CHECKS.items() if zap_id}

_TAG_RE = re.compile(r"<[^>]+>")
_URL_RE = re.compile(r"https?://[^\s<>\"']+")


def origin(url: str) -> str:
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return f"{parts.scheme}://{(parts.hostname or '').lower()}:{port}"


def strip_html(text: str | None, limit: int = 600) -> str:
    """Texto do ZAP vem em HTML: tira as tags e espaços repetidos."""
    plain = html.unescape(_TAG_RE.sub(" ", text or ""))
    return " ".join(plain.split())[:limit]


def urls_in(text: str | None) -> list[str]:
    return _URL_RE.findall(html.unescape(text or ""))


def build_finding(*, tool: str, tool_code: str, tool_version: str | None, category: str,
                  key: str, target_url: str, title: str, severity: str, cwes: list[str],
                  endpoint: str | None, evidence: str, impact: str, recommendation: str,
                  rule_id: str, references: list[str] | None = None, owasp: list[str] | None = None) -> dict:
    """`key` identifica a falha no site (ex.: "check:csp" ou "zap:10098")."""
    fp = sha256(f"web|{origin(target_url)}|{key}")
    return {
        "id": finding_id(tool_code, fp),
        "title": redact(title)[:200],
        "category": category,
        "severity": severity,
        "cve": None,
        "cwe": sorted(set(cwes)),
        "cvss": None,
        "file": None,
        "location": {"start_line": None, "end_line": None, "endpoint": redact(endpoint) if endpoint else None},
        "evidence": redact(evidence),
        "impact": redact(impact) or "-",
        "recommendation": redact(recommendation) or "-",
        "tool": {"name": tool, "version": tool_version, "rule_id": rule_id},
        "status": "Open",
        "verification": "detected",
        "fingerprint": fp,
        "references": [r for r in (references or []) if r][:5],
        "owasp": owasp or [],
    }
