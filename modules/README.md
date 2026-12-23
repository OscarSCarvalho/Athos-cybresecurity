# Módulos de auditoria

Cada módulo é uma especialidade. Uma pasta só é criada quando o módulo é implementado.

| Módulo | Status | Adaptadores |
| --- | --- | --- |
| `secrets/` | Fase 1 | `gitleaks_adapter.py` |
| `code_security/` | Fases 1 e 2 | `semgrep_adapter.py`, `bandit_adapter.py` |
| `dependency_security/` | Fase 2 | `osv_scanner_adapter.py`, `trivy_adapter.py` (partes comuns em `sca.py`) |
| `web_security/` | Fase 3 | `http_headers_adapter.py` (embutida), `zap_adapter.py` (partes comuns em `web.py`) |
| `api_security/` | Fase 3 | `schemathesis_adapter.py` |

## Contrato de um adaptador

Todo adaptador expõe:

```python
TOOL = "nome-no-tools.yaml"
TOOL_CODE = "XX"            # prefixo do ID: ATH-XX-<hash>
OPERATION = "operacao"      # deve existir em config/policies.yaml
CATEGORY = "categoria"      # enum de schemas/finding.schema.json

def build_command(binary, target, raw_path, settings) -> list[str]: ...
def normalize(raw, target, severity_cfg, tool_version=None) -> list[dict]: ...

# Opcionais
OK_EXIT_CODES = {0, 1}      # códigos aceitos quando não há arquivo bruto (padrão: {0})
def sanitize_raw(raw): ...  # limpa a saída bruta antes de gravá-la (ex.: tirar trechos de código)
TARGET_KIND = "url"         # adaptadores web: recebem a URL aprovada em vez da pasta do projeto
```

Adaptadores `TARGET_KIND = "url"` recebem em `settings["runtime"]` a aprovação explícita usada
(`approval`) e, para API, o contrato resolvido (`openapi`). Achados web usam fingerprint por
(origem, verificação): ZAP e a verificação de cabeçalhos não duplicam a mesma falha.

Achados de dependências usam um fingerprint que não depende da ferramenta (ecossistema,
pacote, manifesto e ID da vulnerabilidade). Assim OSV-Scanner e Trivy não duplicam a mesma CVE.

Para adicionar uma ferramenta: crie o adaptador, registre-o em `config/tools.yaml`
(`implemented: true` + `module`), adicione uma saída bruta real em `tests/fixtures/raw/` e
os testes de normalização. `normalize` nunca pode copiar valores de segredos ou trechos de
código para o finding; passe textos livres por `scripts.common.redact()`.
