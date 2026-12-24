# Módulos de auditoria

Cada módulo é uma especialidade. Uma pasta só é criada quando o módulo é implementado.

| Módulo | Status | Adaptadores |
| --- | --- | --- |
| `secrets/` | Fase 1 | `gitleaks_adapter.py` |
| `code_security/` | Fases 1 e 2 | `semgrep_adapter.py`, `bandit_adapter.py` |
| `dependency_security/` | Fase 2 | `osv_scanner_adapter.py`, `trivy_adapter.py` (partes comuns em `sca.py`) |
| `web_security/` | Fase 3 | `http_headers_adapter.py` (embutida), `zap_adapter.py` (partes comuns em `web.py`) |
| `api_security/` | Fase 3 | `schemathesis_adapter.py` |
| `infrastructure_security/` | Fase 5a | `trivy_config_adapter.py`, `checkov_adapter.py`, `kubescape_adapter.py`, `compose_config_adapter.py` (embutida); catálogo de equivalências em `iac.py` |
| `mobile_security/` | Fase 4 | `mobile_config_adapter.py` (embutida), `mobsf_adapter.py` (partes comuns em `mobile.py`) |
| `cloud_security/` | Fase 5b | `prowler_adapter.py` (conta AWS, somente leitura) |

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
OK_EXIT_CODES = {0, 1}      # códigos de saída de sucesso (padrão: {0}); qualquer outro = falha,
                            # mesmo que a ferramenta tenha gravado um arquivo (pode estar vazio)
def sanitize_raw(raw): ...  # limpa a saída bruta antes de gravá-la (ex.: tirar trechos de código)
TARGET_KIND = "url"         # adaptadores web: recebem a URL aprovada em vez da pasta do projeto
TARGET_KIND = "file"        # adaptadores de pacote (MobSF): recebem o arquivo aprovado (APK/IPA)
TARGET_KIND = "cloud"       # adaptadores de conta cloud (Prowler): usam o perfil/regiões/serviços aprovados
def timeout(settings) -> int: ...       # tempo limite próprio (padrão: scan.tool_timeout_seconds)
def tool_version(raw) -> str | None: ...  # versão real lida da saída (ex.: ferramenta via Docker)
```

Adaptadores `TARGET_KIND = "url"` recebem em `settings["runtime"]` a aprovação explícita usada
(`approval`) e, para API, o contrato resolvido (`openapi`). Achados web usam fingerprint por
(origem, verificação): ZAP e a verificação de cabeçalhos não duplicam a mesma falha.

Adaptadores `TARGET_KIND = "file"` recebem em `build_command` o caminho absoluto do pacote e,
em `normalize`, o caminho relativo ao projeto (vai para o campo `file` dos achados). Achados mobile
usam fingerprint por (app, verificação): a verificação embutida de manifestos e o MobSF não
duplicam a mesma falha do mesmo package name/bundle id.

Adaptadores `TARGET_KIND = "cloud"` recebem em `settings["runtime"]["approval"]` a aprovação usada
(perfil, conta, regiões e serviços); o engine já confirmou que o perfil aponta para a conta aprovada.
Achados de cloud usam fingerprint por (provedor, recurso, região, verificação), com o ARN em
`location.endpoint` (não é um arquivo do projeto). O número da conta nunca vai para arquivos
versionados: nas saídas brutas de teste ele vira `123456789012`.

Achados de IaC usam fingerprint por (arquivo, recurso, verificação do catálogo `iac.CHECKS`):
regras equivalentes de Trivy, Checkov e Kubescape viram um achado só. Para uma regra nova virar
equivalente, acrescente o ID dela na verificação certa do catálogo.

Achados de dependências usam um fingerprint que não depende da ferramenta (ecossistema,
pacote, manifesto e ID da vulnerabilidade). Assim OSV-Scanner e Trivy não duplicam a mesma CVE.

Para adicionar uma ferramenta: crie o adaptador, registre-o em `config/tools.yaml`
(`implemented: true` + `module`), adicione uma saída bruta real em `tests/fixtures/raw/` e
os testes de normalização. `normalize` nunca pode copiar valores de segredos ou trechos de
código para o finding; passe textos livres por `scripts.common.redact()`.
