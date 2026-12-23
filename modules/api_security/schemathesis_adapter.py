"""Adaptador Schemathesis: testes de API gerados a partir do OpenAPI (operação `api_testing`).

Por padrão roda SÓ métodos de leitura (GET/HEAD), sem a fase "coverage" (que envia métodos não
declarados, como TRACE) e sem a verificação de métodos não suportados. POST/PUT/PATCH/DELETE só
com `allow_write_methods: true` na aprovação explícita, porque podem alterar dados.
"""
from __future__ import annotations

from pathlib import Path

from modules.web_security.web import build_finding

TOOL = "schemathesis"
TOOL_CODE = "ST"
OPERATION = "api_testing"
CATEGORY = "api_security"
TARGET_KIND = "url"
OK_EXIT_CODES = {0, 1}    # 1 = falhas encontradas

# código -> (severidade Athos, CWEs, OWASP API Top 10 2023). Demais códigos: conformidade (Informational).
CODES = {
    "ST101": ("Medium", ["CWE-754"], ["API8:2023 - Security Misconfiguration"]),
    "ST102": ("Medium", ["CWE-754"], ["API8:2023 - Security Misconfiguration"]),
    "ST201": ("Low", ["CWE-20"], []),
    "ST203": ("Low", ["CWE-20"], []),
    "ST301": ("Low", [], []),
    "ST302": ("Low", [], []),
    "ST401": ("High", ["CWE-306"], ["API2:2023 - Broken Authentication"]),
    "ST402": ("High", ["CWE-639"], ["API1:2023 - Broken Object Level Authorization"]),
}
IMPACT = {
    "ST101": "Erro 5xx com entrada gerada: entrada não tratada pode derrubar o serviço ou vazar detalhes internos.",
    "ST401": "A operação respondeu sem autenticação: dados ou ações podem estar expostos a qualquer pessoa.",
    "ST402": "Um usuário conseguiu acessar objeto de outro (BOLA): vazamento ou alteração de dados alheios.",
}


def build_command(binary: str, target: str, raw_path: Path, settings: dict) -> list[str]:
    runtime = settings.get("runtime", {})
    approval = runtime.get("approval") or {}
    cfg = settings.get("schemathesis", {})
    # Sem cache de falhas: senão o Schemathesis grava .schemathesis/ (com dados das requisições)
    # na pasta de onde foi chamado. Só dá para desligar por arquivo de configuração.
    config_path = Path(raw_path).with_name("schemathesis.toml")
    config_path.write_text("[cache]\nenabled = false\n", encoding="utf-8")
    cmd = [binary, "--config-file", str(config_path), "run", str(runtime["openapi"]), "--url", str(target),
           "--checks", "all", "--max-examples", str(int(cfg.get("max_examples", 50))),
           "--request-timeout", "10", "--rate-limit", str(cfg.get("rate_limit", "20/s")),
           "--generation-database", "none", "--no-color",
           "--report", "json", "--report-json-path", str(raw_path)]
    if approval.get("allow_write_methods") is not True:
        cmd += ["--phases", "examples,fuzzing", "--exclude-checks", "unsupported_method",
                "--include-method", "GET", "--include-method", "HEAD"]
    return cmd


def sanitize_raw(raw: dict | None) -> dict | None:
    if raw:
        raw.pop("command", None)   # pode conter cabeçalhos de autenticação (-H) em fases futuras
    return raw


def normalize(raw: dict | None, target: str, severity_cfg: dict, tool_version: str | None = None) -> list[dict]:
    version = tool_version or (raw or {}).get("schemathesis_version")
    findings = []
    for failure in (raw or {}).get("failures", []):
        code = str(failure.get("code", "ST000"))
        severity, cwes, owasp = CODES.get(code, ("Informational", [], []))
        for operation in failure.get("operations") or ["(operação não informada)"]:
            findings.append(build_finding(
                tool=TOOL, tool_code=TOOL_CODE, tool_version=version, category=CATEGORY,
                key=f"api:{code}:{operation}", target_url=str(target),
                title=f"{failure.get('title', code)} em {operation}", severity=severity, cwes=cwes,
                endpoint=operation,
                evidence=(f"Schemathesis {code} ({failure.get('type')}, severidade nativa "
                          f"{failure.get('severity')}) em {operation}: {failure.get('count', 1)} ocorrência(s)."),
                impact=IMPACT.get(code, "A API não se comporta como o contrato OpenAPI descreve."),
                recommendation=(f"Reproduza com 'schemathesis explain {code}' e corrija a validação/"
                                "tratamento de erro da operação; depois rode o teste de novo."),
                rule_id=code, references=["https://schemathesis.readthedocs.io/"], owasp=owasp,
            ))
    return findings
