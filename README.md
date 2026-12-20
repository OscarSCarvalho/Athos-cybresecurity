# Athos Cybersecurity Engine

**AI-Powered Application Security & DevSecOps** — uma Skill para o Claude Code que audita a
segurança de software usando ferramentas gratuitas e open source.

O Claude é o **cérebro** (planeja, coordena, interpreta). As **ferramentas** fazem as
verificações técnicas. Toda execução segue o **modo Guided**: nada sensível roda sem
autorização registrada.

> Versão 0.1.0 — Fase 1 (Fundação). Disponível: inventário tecnológico, verificação de
> ferramentas, detecção de segredos (Gitleaks) e SAST (Semgrep CE), com relatório Markdown.

> **Retomando o trabalho?** Leia o [`MEMORY.md`](MEMORY.md) (onde paramos e próximos passos).
> O plano completo está em [`docs/PLANO_OFICIAL.md`](docs/PLANO_OFICIAL.md).

## Como funciona

```
plan (automático)  ->  você aprova  ->  run (escopo aprovado)  ->  Claude analisa e explica
detect_stack                           gitleaks + semgrep          findings.json + report.md
check_tools                            normalização p/ schema      audit-log.jsonl
```

## Instalação

Pré-requisitos: Python 3.10+, Git. No Windows, recomenda-se WSL2 para o Semgrep.

```bash
git clone https://github.com/OscarSCarvalho/Athos-cybresecurity.git
cd Athos-cybresecurity
pip install -r requirements.txt
python scripts/check_tools.py          # mostra o que falta instalar
```

Ferramentas da Fase 1:

| Ferramenta | Windows | Linux / WSL2 |
| --- | --- | --- |
| Gitleaks | `winget install Gitleaks.Gitleaks` | binário em github.com/gitleaks/gitleaks/releases |
| Semgrep CE | use o WSL2 | `pip install semgrep` |

### Registrar como Skill do Claude Code

Linux / WSL2:
```bash
mkdir -p ~/.claude/skills
ln -s "$(pwd)" ~/.claude/skills/athos-security-audit
```

Windows (PowerShell):
```powershell
New-Item -ItemType Junction -Path "$env:USERPROFILE\.claude\skills\athos-security-audit" -Target (Get-Location)
```

Depois, dentro da pasta de qualquer projeto no Claude Code:

```
/athos-security-audit
```
ou peça: *"Execute uma auditoria de segurança neste projeto com o Athos."*

## Uso direto pelos scripts

```bash
# 1. Plano (automático, não executa scanners)
python scripts/run_audit.py plan /caminho/do/projeto

# 2. Autorização: copie config/authorization.yaml para reports/authorizations/projeto.yaml
#    e preencha authorized: true, target_path, approved_by, operations: [sast, secrets_scan]

# 3. Execução do escopo aprovado
python scripts/run_audit.py run /caminho/do/projeto --authorization reports/authorizations/projeto.yaml
```

Resultado em `reports/<data>-<projeto>/`:

| Arquivo | Conteúdo |
| --- | --- |
| `report.md` | Relatório técnico |
| `findings.json` | Auditoria completa no formato `schemas/audit.schema.json` |
| `raw/` | Saídas originais das ferramentas (segredos já mascarados) |
| `audit-log.jsonl` | Registro de cada operação executada |

A pasta `reports/` é ignorada pelo git: relatórios de segurança não devem ser versionados.

## Modo Guided

| Operação | Aprovação |
| --- | --- |
| Identificar tecnologias, verificar ferramentas | automática |
| SAST, segredos, dependências, IaC (leitura) | autorização inicial do projeto |
| DAST, APIs, mobile, cloud real | aprovação explícita (fases futuras) |
| Exploração | aprovação específica + laboratório (fases futuras) |
| Modificar código / infraestrutura | nunca automático |

Detalhes em `config/policies.yaml`.

## Estrutura

```
SKILL.md              instruções da Skill (carregamento progressivo das referências)
config/               settings, catálogo de ferramentas, severidade, políticas, autorização
schemas/              finding / audit / tool-result (JSON Schema 2020-12)
scripts/              detect_stack, check_tools, run_audit, normalize_results, generate_report
modules/              adaptadores por especialidade (secrets, code_security)
references/           OWASP Top 10:2025, CWE, CVSS
templates/            modelo do relatório técnico
tests/                Pytest com fixtures e saídas reais das ferramentas
```

## Testes

```bash
python -m pytest
```

O teste de execução real roda Gitleaks e Semgrep (com regras locais, sem internet) quando
estão instalados; caso contrário é pulado.

## Limitações

- Auditoria automatizada e parcial; **não** é certificação de segurança.
- Semgrep CE tem cobertura limitada em análises entre arquivos e funções; por padrão ele
  ignora pastas `tests/`. A configuração `p/default` precisa de internet (regras do registro).
- Gitleaks no modo `dir` analisa só os arquivos atuais; use `mode: git` em
  `config/settings.yaml` para o histórico.

## Roadmap

1. **Fundação** (esta versão) · 2. Ferramentas e execução (SCA, instalador) · 3. Web e APIs ·
4. Mobile · 5. Infraestrutura e Cloud · 6. Produção e Runtime · 7. Inteligência e relatórios ·
8. Validação final.

## Licença

MIT. Cada ferramenta externa tem sua própria licença (veja `config/tools.yaml`).
