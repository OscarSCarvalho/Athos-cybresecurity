# Athos Cybersecurity Engine

**AI-Powered Application Security & DevSecOps** — uma Skill para o Claude Code que audita a
segurança de software usando ferramentas gratuitas e open source.

O Claude é o **cérebro** (planeja, coordena, interpreta). As **ferramentas** fazem as
verificações técnicas. Toda execução segue o **modo Guided**: nada sensível roda sem
autorização registrada.

> **Versão 1.0.0** (2026-12-24). Critérios da v1.0 com evidências em
> [`docs/CRITERIOS_V1.md`](docs/CRITERIOS_V1.md); limitações em [`docs/LIMITACOES.md`](docs/LIMITACOES.md). Disponível: inventário tecnológico, verificação e
> instalação guiada de ferramentas, detecção de segredos (Gitleaks), SAST (Semgrep CE pelo Docker
> e Bandit), dependências vulneráveis (OSV-Scanner e Trivy), verificação de manifestos Android/iOS,
> análise de Dockerfile, docker-compose, Terraform e Kubernetes (Trivy, Checkov, Kubescape) e, com
> aprovação explícita de uso único, testes dinâmicos (cabeçalhos HTTP, OWASP ZAP passivo e
> Schemathesis), análise estática de APK/IPA com o MobSF (Docker, sem rede) e auditoria de conta
> AWS com o Prowler (somente leitura). Correlação de achados repetidos, relatório técnico,
> relatório executivo, plano de remediação, triagem de falsos positivos, reteste e exportação SARIF.

> **Retomando o trabalho?** Leia o [`MEMORY.md`](MEMORY.md) (onde paramos e próximos passos).
> O plano completo está em [`docs/PLANO_OFICIAL.md`](docs/PLANO_OFICIAL.md).

## Como funciona

```
plan (automático)  ->  você aprova  ->  run (escopo aprovado)  ->  Claude analisa e explica
detect_stack                           gitleaks, semgrep, bandit   findings.json + findings.sarif
check_tools                            osv-scanner, trivy          report.md (técnico)
                                       manifestos mobile           executive.md (executivo)
                                                                   remediation-plan.md
                                                                   audit-log.jsonl
                                       trivy config, checkov,
                                       kubescape, compose (IaC)
                                       normalização p/ schema
                                       correlação + plano de ações

aprovação explícita (uso único)  ->  run --operations dast,api_testing --target-url URL
                                     cabeçalhos HTTP, ZAP passivo, Schemathesis
                                 ->  run --operations mobile_reversing --target-file app.apk
                                     MobSF (Docker, sem rede, só análise estática)
                                 ->  run --operations cloud_audit --cloud-profile PERFIL
                                     Prowler (Docker, conta AWS somente leitura)
```

## Instalação

Pré-requisitos: Python 3.10+, Git. Docker para Semgrep, Checkov, MobSF e Prowler.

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
| Semgrep CE | `docker pull semgrep/semgrep:1.189.0` (~1,6 GB) | `docker pull semgrep/semgrep:1.189.0` |
| Bandit | `pip install bandit` | `pip install bandit` |
| OSV-Scanner | `winget install Google.OSVScanner` | binário em github.com/google/osv-scanner/releases |
| Trivy | `winget install AquaSecurity.Trivy` | apt/rpm/binário em trivy.dev |
| OWASP ZAP (precisa de Java 17+) | `winget install ZAP.ZAP` | zaproxy.org/download |
| Schemathesis | `pip install schemathesis` | `pip install schemathesis` |
| Checkov (precisa do Docker) | `docker pull bridgecrew/checkov:latest` | idem (ou `pip install checkov`) |
| Kubescape | `winget install kubescape.kubescape` | kubescape.io/docs/install-cli |
| MobSF (precisa do Docker) | `docker pull opensecurity/mobile-security-framework-mobsf:latest` | idem |
| JADX (uso manual) | `winget install Skylot.jadx` | github.com/skylot/jadx/releases |
| Apktool (uso manual) | apktool.org/docs/install | apktool.org/docs/install |

As verificações de cabeçalhos HTTP, de manifestos mobile e de docker-compose são embutidas no
Athos (não precisam de instalação). Todas as ferramentas são gratuitas e open source; Checkov e
Kubescape têm plataformas pagas (Prisma Cloud e ARMO) que o Athos **não** usa: sem cadastro, sem
chave de API e sem envio de resultados. O MobSF já usa JADX e Apktool por dentro do container; os dois ficam no
catálogo só para análise manual.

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

# 4. (Opcional) Teste dinâmico de um sistema rodando: acrescente uma entrada em
#    explicit_approvals (veja config/authorization.yaml) e rode
python scripts/run_audit.py run /caminho/do/projeto --authorization reports/authorizations/projeto.yaml \
  --operations dast,api_testing --target-url http://127.0.0.1:3000
```

```bash
# 5. (Opcional) Análise de um APK/IPA: o plan mostra o SHA-256 do pacote; a entrada em
#    explicit_approvals leva target_file + sha256
python scripts/run_audit.py run /caminho/do/projeto --authorization reports/authorizations/projeto.yaml \
  --operations mobile_reversing --target-file release/app-release.apk
```

```bash
# 6. (Opcional) Auditoria de uma conta AWS (somente leitura): a entrada em explicit_approvals leva
#    provider, profile, account_id, regions e services. Antes do scan o engine confere, com
#    "aws sts get-caller-identity", que o perfil aponta para a conta aprovada; se não, para.
python scripts/run_audit.py run reports/laboratorio-aws --authorization reports/authorizations/laboratorio-aws.yaml \
  --operations cloud_audit --cloud-profile athos-prowler
```

Cada aprovação explícita vale **uma execução**: o engine grava `used_at` no arquivo e recusa
reutilizá-la. Alvos fora de localhost/rede privada exigem `allow_external: true`. Na análise de
pacote mobile, um arquivo alterado depois da aprovação é bloqueado (o SHA-256 não confere).

Resultado em `reports/<data>-<projeto>/`:

| Arquivo | Conteúdo |
| --- | --- |
| `report.md` | Relatório técnico, com os apontamentos repetidos agrupados (correlação) |
| `executive.md` | Relatório executivo: nível de risco, principais riscos em linguagem simples, o que fazer primeiro |
| `remediation-plan.md` | Plano de remediação: ações (P1 a P4) que resolvem os achados, por prioridade |
| `retest.md` | Só no reteste (`--baseline`): corrigidos, continuam, novos e não verificados |
| `findings.json` | Auditoria completa no formato `schemas/audit.schema.json` (com `correlation` e `remediation`) |
| `findings.sarif` | Os mesmos achados em SARIF 2.1.0 (VS Code, GitHub Code Scanning) |
| `raw/` | Saídas originais das ferramentas (segredos mascarados, trechos de código do Bandit removidos) |
| `audit-log.jsonl` | Registro de cada operação executada |

A pasta `reports/` é ignorada pelo git: relatórios de segurança não devem ser versionados.

### Triagem e reteste

```bash
# 1. registrar decisões (motivo e nome obrigatórios); ficam em reports/triage/<projeto>.yaml
python scripts/triage.py list  reports/<auditoria>/findings.json
python scripts/triage.py add   reports/<auditoria>/findings.json --id ATH-BD-xxxx \
    --status false_positive --reason "só o import do módulo" --by "Oscar"
python scripts/triage.py apply reports/<auditoria>/findings.json   # refaz os relatórios
# 2. depois de corrigir: reteste comparando com a auditoria anterior
python scripts/run_audit.py run <pasta> --authorization ... --baseline reports/<auditoria>
```

Falso positivo e risco aceito saem da contagem e do plano de ações, mas ficam listados no
relatório técnico. A decisão sobre um problema vale para todos os apontamentos do grupo e para
as próximas auditorias, mesmo que a linha mude (casamento por ferramenta + regra + arquivo,
só quando não há ambiguidade). No reteste, um achado só é "corrigido" se a ferramenta que o
encontrou rodou com sucesso; senão fica "não verificado".

## Modo Guided

| Operação | Aprovação |
| --- | --- |
| Identificar tecnologias, verificar ferramentas | automática |
| SAST, segredos, dependências, IaC (leitura de Docker/compose/Terraform/Kubernetes) | autorização inicial do projeto |
| DAST e testes de API (sistema rodando) | aprovação explícita de uso único, com URL |
| Análise de pacote mobile (APK/IPA, MobSF) | aprovação explícita de uso único, com arquivo + SHA-256 |
| Cloud real (conta AWS, Prowler) | aprovação explícita de uso único, com perfil e número da conta |
| Scan ativo, exploração | aprovação específica + laboratório (fases futuras) |
| Modificar código / infraestrutura | nunca automático |

Detalhes em `config/policies.yaml`.

## Estrutura

```
SKILL.md              instruções da Skill (carregamento progressivo das referências)
config/               settings, catálogo de ferramentas, severidade, políticas, autorização
schemas/              finding / audit / tool-result (JSON Schema 2020-12)
scripts/              detect_stack, check_tools, install_tools, run_audit, normalize_results,
                      generate_report, export_sarif, http_check, mobile_check, mobsf_scan,
                      checkov_scan, compose_check, semgrep_scan, prowler_scan, correlate,
                      remediation, matching, triage, retest, validate_lab
modules/              adaptadores por especialidade (secrets, code_security, dependency_security,
                      web_security, api_security, mobile_security, infrastructure_security,
                      cloud_security)
references/           OWASP Top 10:2025, OWASP API Top 10:2023, OWASP MASVS v2, CWE, CVSS
templates/            modelo do relatório técnico
tests/                Pytest com fixtures e saídas reais das ferramentas; tests/security/ tenta
                      burlar o modo Guided e lê arquivos hostis
```

## Testes

```bash
python -m pytest
```

Os testes de execução real rodam as ferramentas que estiverem instaladas e pulam as demais:
Gitleaks + Semgrep (Docker sem rede, regras locais, sem internet), Gitleaks + Bandit (sem internet),
OSV-Scanner + Trivy (**precisa de internet**: OSV.dev e banco do Trivy), ZAP, Schemathesis e
MobSF (precisa do Docker rodando e da imagem; leva ~1 minuto), e Trivy config + Checkov +
Kubescape (Checkov sem rede; Trivy e Kubescape baixam as regras públicas, **precisa de internet**).

Os testes web usam um **laboratório local** (`tests/fixtures/lab_server.py`): um servidor
Python propositalmente inseguro que sobe em 127.0.0.1 só durante o teste. Para usá-lo à mão:
`python tests/fixtures/lab_server.py 8099`.

Os testes mobile usam apps de laboratório em `tests/fixtures/projects/vulnerable_android_app` e
`vulnerable_ios_app`. O APK é compilado na hora por `tests/fixtures/build_lab_apk.py` com o
Android SDK local (aapt2, d8, apksigner) e um JDK, sem Gradle e sem internet; sem SDK, o teste
real do MobSF é pulado.

Os testes de IaC usam `tests/fixtures/projects/vulnerable_infra`: Dockerfile, docker-compose,
Terraform (AWS) e Kubernetes propositalmente inseguros, que só são lidos (nada é aplicado).

## Limitações

Lista completa em [`docs/LIMITACOES.md`](docs/LIMITACOES.md); segurança do próprio Athos em
[`docs/SEGURANCA.md`](docs/SEGURANCA.md).
Medidas contra o OWASP Juice Shop em [`docs/VALIDACAO.md`](docs/VALIDACAO.md): o Athos encontrou na
linha 26% dos trechos de código vulneráveis marcados (a maioria dos demais são falhas de lógica e
de controle de acesso) e as bibliotecas vulneráveis de propósito.

- Auditoria automatizada e parcial; **não** é certificação de segurança nem substitui revisão
  humana ou pentest.
- O ZAP passivo usa o *spider* tradicional: em aplicações SPA (Angular, React, Vue) ele enxerga
  poucas páginas.
- Semgrep CE tem cobertura limitada em análises entre arquivos e funções; por padrão ele
  ignora pastas `tests/`. A configuração `p/default` precisa de internet para baixar as regras do
  registro (só o nome do conjunto é enviado); o scan em si roda num container sem rede, com o
  projeto só leitura, sem login e sem o motor pago (Semgrep Pro).
- Gitleaks no modo `dir` analisa só os arquivos atuais; use `mode: git` em
  `config/settings.yaml` para o histórico.
- SCA (OSV-Scanner e Trivy) aponta versões vulneráveis, não se a falha é alcançável pelo
  código. Precisa de internet e dos manifestos/lockfiles do projeto; sem lockfile, versões
  exatas e dependências indiretas podem ficar de fora.
- Bandit cobre só Python, arquivo a arquivo.
- DAST nesta fase é **passivo**: o ZAP só segue links (GET), sem enviar formulários e sem
  ataques; páginas atrás de login não são cobertas. A verificação de cabeçalhos não testa TLS.
- Schemathesis roda sem autenticação e, por padrão, só com GET/HEAD; precisa do contrato OpenAPI.
- Mobile: a verificação embutida lê o código-fonte (não o manifesto final mesclado pelo build). O
  MobSF faz só análise estática, sem rede e sem executar o app (sem emulador nem Frida); regras de
  código apontam classes decompiladas, e apps ofuscados podem ter decompilação incompleta.
- IaC: as ferramentas leem os arquivos como estão escritos (variáveis e módulos remotos do
  Terraform, valores do Helm e políticas do cluster podem mudar a realidade). O Checkov gratuito
  não informa severidade (regras fora do catálogo do Athos ficam Low). Nenhum cluster rodando é
  auditado nesta versão. Imagens Docker prontas ainda não são analisadas.
- Cloud: só AWS, pelo Prowler (CLI gratuita, via Docker), com permissões de leitura
  (SecurityAudit + ViewOnlyAccess) e só nas regiões e serviços aprovados. O Prowler lê
  configurações; não vê dados dentro dos serviços nem corrige nada (`--fixer` nunca é usado). Os
  títulos e recomendações vêm do Prowler, em inglês.

## Roadmap

1. Fundação · 2. Ferramentas e execução · 3. Web e APIs · 4. Mobile · 5. Infraestrutura e Cloud
(5a: IaC; **5b nesta versão**: conta AWS real com Prowler) · 6. Produção e Runtime · 7. Inteligência e relatórios ·
8. Validação final.

## Licença

MIT. Cada ferramenta externa tem sua própria licença (veja `config/tools.yaml`).
