# Athos Cybersecurity Engine

**AI-Powered Application Security & DevSecOps** — uma Skill para o Claude Code que audita a
segurança de software usando ferramentas gratuitas e open source.

O Claude é o **cérebro** (planeja, coordena, interpreta). As **ferramentas** fazem as
verificações técnicas. Toda execução segue o **modo Guided**: nada sensível roda sem
autorização registrada.

> Versão 0.2.0 — Fase 2 (Ferramentas e execução). Disponível: inventário tecnológico,
> verificação e instalação guiada de ferramentas, detecção de segredos (Gitleaks), SAST
> (Semgrep CE e Bandit) e dependências vulneráveis (OSV-Scanner e Trivy), com relatório
> Markdown e exportação SARIF.

> **Retomando o trabalho?** Leia o [`MEMORY.md`](MEMORY.md) (onde paramos e próximos passos).
> O plano completo está em [`docs/PLANO_OFICIAL.md`](docs/PLANO_OFICIAL.md).

## Como funciona

```
plan (automático)  ->  você aprova  ->  run (escopo aprovado)  ->  Claude analisa e explica
detect_stack                           gitleaks, semgrep, bandit   findings.json + report.md
check_tools                            osv-scanner, trivy          findings.sarif
                                       normalização p/ schema      audit-log.jsonl
```

## Instalação

Pré-requisitos: Python 3.10+, Git. No Windows, recomenda-se WSL2 para o Semgrep.

```bash
git clone https://github.com/OscarSCarvalho/Athos-cybresecurity.git
cd Athos-cybresecurity
pip install -r requirements.txt
python scripts/check_tools.py          # mostra o que falta instalar
python scripts/install_tools.py        # mostra como instalar (não instala nada)
python scripts/install_tools.py --tools gitleaks,osv-scanner,trivy,bandit --yes   # instala
```

O instalador só instala com `--yes` **e** com as ferramentas nomeadas em `--tools`; cada
instalação fica registrada em `reports/install-log.jsonl`. No Windows usa o winget (ou pip).

| Ferramenta | Windows | Linux / WSL2 |
| --- | --- | --- |
| Gitleaks | `winget install Gitleaks.Gitleaks` | binário em github.com/gitleaks/gitleaks/releases |
| Semgrep CE | use o WSL2 | `pip install semgrep` |
| Bandit | `pip install bandit` | `pip install bandit` |
| OSV-Scanner | `winget install Google.OSVScanner` | binário em github.com/google/osv-scanner/releases |
| Trivy | `winget install AquaSecurity.Trivy` | apt/rpm/binário em trivy.dev |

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
#    e preencha authorized: true, target_path, approved_by,
#    operations: [sast, secrets_scan, dependency_scan]

# 3. Execução do escopo aprovado
python scripts/run_audit.py run /caminho/do/projeto --authorization reports/authorizations/projeto.yaml
```

Resultado em `reports/<data>-<projeto>/`:

| Arquivo | Conteúdo |
| --- | --- |
| `report.md` | Relatório técnico |
| `findings.json` | Auditoria completa no formato `schemas/audit.schema.json` |
| `findings.sarif` | Os mesmos achados em SARIF 2.1.0 (VS Code, GitHub Code Scanning) |
| `raw/` | Saídas originais das ferramentas (segredos mascarados, trechos de código do Bandit removidos) |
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
scripts/              detect_stack, check_tools, install_tools, run_audit, normalize_results,
                      generate_report, export_sarif
modules/              adaptadores por especialidade (secrets, code_security, dependency_security)
references/           OWASP Top 10:2025, CWE, CVSS
templates/            modelo do relatório técnico
tests/                Pytest com fixtures e saídas reais das ferramentas
```

## Testes

```bash
python -m pytest
```

Os testes de execução real rodam as ferramentas que estiverem instaladas e pulam as demais:
Gitleaks + Semgrep (regras locais, sem internet), Gitleaks + Bandit (sem internet) e
OSV-Scanner + Trivy (**precisa de internet**: OSV.dev e banco do Trivy).

## Limitações

- Auditoria automatizada e parcial; **não** é certificação de segurança.
- Semgrep CE tem cobertura limitada em análises entre arquivos e funções; por padrão ele
  ignora pastas `tests/`. A configuração `p/default` precisa de internet (regras do registro).
- Gitleaks no modo `dir` analisa só os arquivos atuais; use `mode: git` em
  `config/settings.yaml` para o histórico.
- SCA (OSV-Scanner e Trivy) aponta versões vulneráveis, não se a falha é alcançável pelo
  código. Precisa de internet e dos manifestos/lockfiles do projeto; sem lockfile, versões
  exatas e dependências indiretas podem ficar de fora. Nesta fase o Trivy analisa só
  dependências (containers e IaC chegam na Fase 5).
- Bandit cobre só Python, arquivo a arquivo.

## Roadmap

1. Fundação · 2. **Ferramentas e execução** (esta versão: SCA, Bandit, instalador, SARIF) · 3. Web e APIs ·
4. Mobile · 5. Infraestrutura e Cloud · 6. Produção e Runtime · 7. Inteligência e relatórios ·
8. Validação final.

## Licença

MIT. Cada ferramenta externa tem sua própria licença (veja `config/tools.yaml`).
