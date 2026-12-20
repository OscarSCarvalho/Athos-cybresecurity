# Módulos de auditoria

Cada módulo é uma especialidade. Uma pasta só é criada quando o módulo é implementado.

| Módulo | Status | Adaptadores |
| --- | --- | --- |
| `secrets/` | Fase 1 | `gitleaks_adapter.py` |
| `code_security/` | Fase 1 | `semgrep_adapter.py` |

## Contrato de um adaptador

Todo adaptador expõe:

```python
TOOL = "nome-no-tools.yaml"
TOOL_CODE = "XX"            # prefixo do ID: ATH-XX-<hash>
OPERATION = "operacao"      # deve existir em config/policies.yaml
CATEGORY = "categoria"      # enum de schemas/finding.schema.json

def build_command(binary, target, raw_path, settings) -> list[str]: ...
def normalize(raw, target, severity_cfg, tool_version=None) -> list[dict]: ...
```

Para adicionar uma ferramenta: crie o adaptador, registre-o em `config/tools.yaml`
(`implemented: true` + `module`), adicione uma saída bruta real em `tests/fixtures/raw/` e
os testes de normalização. `normalize` nunca pode copiar valores de segredos ou trechos de
código para o finding; passe textos livres por `scripts.common.redact()`.
