# Projeto oficial — Athos Cybersecurity Engine

> Versão 1.0 — Planejamento. Este é o contexto original do projeto, definido por Oscar em
> 2026-12-20, registrado aqui para consulta. O estado atual e as decisões tomadas desde então
> ficam em [`MEMORY.md`](../MEMORY.md).

**AI-Powered Application Security & DevSecOps**
Uma Skill especializada em auditoria, análise e validação de segurança de software, utilizando
inteligência artificial e ferramentas gratuitas e open source.

## Decisões oficiais

- Abrangência: completa.
- Execução: assistida (Guided).
- Escopo: multiplataforma.
- Tecnologias: Web, APIs, Mobile, bancos de dados, infraestrutura, containers e cloud.
- Ferramentas: gratuitas e open source, priorizando uso comercial permitido.
- Ambiente principal: Claude Code.

## 1. Visão estratégica

O Athos Cybersecurity Engine será um agente de segurança que acompanhará o ciclo de vida
completo de um software. Ele deverá atuar como uma equipe multidisciplinar de segurança,
combinando conhecimentos de:

- Application Security (AppSec).
- Secure Software Development.
- DevSecOps.
- API Security.
- Mobile Security.
- Cloud Security.
- Infrastructure Security.
- Database Security.
- Penetration Testing autorizado.
- Security Operations.

**Decisão arquitetural importante:** não vamos tentar transformar o Claude em um scanner. O
Claude será o cérebro que planeja, coordena e interpreta as análises. As ferramentas
especializadas serão responsáveis pelas verificações técnicas. Essa separação é fundamental
para obter resultados confiáveis, reproduzíveis e auditáveis.

## 2. Arquitetura técnica

**Camada de inteligência (Claude):** SKILL.md · Planejamento · Orquestração · Interpretação

**Especialistas:**

| Especialidade | Escopo |
| --- | --- |
| Code Security | SAST · Secrets · SCA |
| Web & API Security | DAST · API · Auth |
| Mobile Security | Android · iOS |
| Infrastructure | Docker · Terraform · K8s |
| Database Security | SQL · Permissões · Dados |
| Cloud Security | AWS · IAM · Configurações |
| Runtime Security | Containers · Hosts |
| Network Security | TLS · Portas · Serviços |

**Camada de execução:** Scripts Python · Bash · Scanners · CLI · Adaptadores
**Camada de evidências:** JSON · SARIF · Logs · Resultados · Inventário
**Camada de resultados:** Relatório · Classificação · Plano de correção · Reteste

| Camada | Responsabilidade |
| --- | --- |
| Inteligência | Entender o projeto e planejar a auditoria |
| Especialistas | Selecionar as verificações necessárias |
| Execução | Rodar ferramentas em ambiente controlado |
| Evidências | Armazenar resultados originais e rastreáveis |
| Resultados | Consolidar riscos e gerar relatórios |

A Skill não deverá instalar ou executar todas as ferramentas indiscriminadamente. Primeiro
identificará a tecnologia e selecionará os scanners pertinentes.

## 3. Catálogo oficial de ferramentas gratuitas

A ferramenta só será acionada quando fizer sentido para a tecnologia identificada.

### 3.1 Código-fonte e desenvolvimento (prioridade alta)

| Ferramenta | Uso | Licença |
| --- | --- | --- |
| Semgrep CE | Análise estática SAST | Open source |
| Bandit | Segurança em Python | Apache 2.0 |
| Gitleaks | Detecção de segredos | MIT |
| detect-secrets | Prevenção de segredos | Apache 2.0 |
| Ruff | Análise de código Python | MIT |

O Semgrep CE tem limitações em análises complexas entre arquivos e funções. Não deve ser
tratado como garantia de detecção completa.

### 3.2 Dependências e cadeia de suprimentos

| Ferramenta | Uso |
| --- | --- |
| OWASP Dependency-Check | Bibliotecas com vulnerabilidades conhecidas |
| Trivy | Vulnerabilidades em dependências, imagens e configurações |
| OSV-Scanner | Consulta ao banco OSV |
| Syft | Inventário SBOM |
| Grype | Vulnerabilidades de SBOMs e imagens |

### 3.3 Segurança Web

| Ferramenta | Uso |
| --- | --- |
| OWASP ZAP | DAST e testes de aplicações Web |
| Nuclei | Verificações por templates |
| Nikto | Avaliação de servidores Web |
| testssl.sh | Testes de SSL/TLS (GPLv2) |
| httpx | Identificação e inspeção de serviços HTTP |

### 3.4 Segurança de APIs

| Ferramenta | Uso |
| --- | --- |
| Schemathesis | Testes automatizados baseados em OpenAPI |
| OWASP ZAP | Testes dinâmicos de APIs |
| Postman | Testes funcionais e validação de autenticação |
| 42Crunch API Conformance Scan | Conformidade de APIs (verificar limites do plano gratuito) |

### 3.5 Segurança Mobile (Android e iOS)

| Ferramenta | Uso |
| --- | --- |
| MobSF | Análise estática e dinâmica |
| JADX | Inspeção de código de APK |
| Apktool | Engenharia reversa de APK |
| Frida | Instrumentação dinâmica |
| Objection | Avaliação dinâmica |

Referências metodológicas: OWASP MASVS e MASTG.

### 3.6 Containers e infraestrutura

| Ferramenta | Uso |
| --- | --- |
| Checkov | Terraform e IaC |
| Terrascan | Infraestrutura como código |
| Trivy | Docker e containers |
| Kubescape | Segurança Kubernetes |
| kube-bench | Configurações Kubernetes |
| Hadolint | Boas práticas de Dockerfiles |

### 3.7 Banco de dados e cloud

| Ferramenta | Uso |
| --- | --- |
| ScoutSuite | Configurações de cloud |
| Prowler | Segurança AWS e outras clouds |
| Cloudsplaining | Permissões IAM da AWS |
| pgAudit | Auditoria de atividades PostgreSQL |
| SQLFluff | Análise e padronização de SQL |

### 3.8 Produção e monitoramento

| Ferramenta | Uso |
| --- | --- |
| Wazuh | SIEM, monitoramento e detecção |
| Falco | Comportamentos suspeitos em runtime |
| Suricata | Detecção e prevenção de ameaças de rede |
| Zeek | Monitoramento de tráfego de rede |
| OpenVAS / Greenbone CE | Gestão de vulnerabilidades de infraestrutura |

### 3.9 Identidade, autenticação e segredos

| Ferramenta | Uso |
| --- | --- |
| HashiCorp Vault Community | Gerenciamento de segredos |
| OpenBao | Gerenciamento de segredos open source |
| Keycloak | IAM, SSO e autenticação |
| OWASP ZAP | Fluxos de autenticação e autorização |

**Licenças:** gratuito não significa necessariamente open source ou livre para uso comercial.
Cada ferramenta terá registro de versão, licença, dependências, restrições e data da última
validação.

## 4. Estratégia de seleção inteligente

| Tecnologia identificada | Ferramentas selecionadas |
| --- | --- |
| Python + Django | Semgrep, Bandit, Gitleaks, Dependency-Check |
| React + Node.js | Semgrep, Gitleaks, Trivy, OSV-Scanner |
| Java + Spring Boot | Semgrep, Dependency-Check, ZAP |
| Android APK | MobSF, JADX, Apktool |
| iOS IPA | MobSF e ferramentas compatíveis |
| Docker + PostgreSQL | Trivy, Checkov, pgAudit |
| AWS + Terraform | Prowler, Checkov, ScoutSuite |
| Kubernetes | Kubescape, kube-bench, Trivy, Falco |

O Claude não deverá assumir que uma ferramenta encontrou ou corrigiu uma falha sem analisar
suas evidências.

## 5. Estrutura de arquivos planejada

```
athos-cybersecurity-engine/
├── SKILL.md, README.md, LICENSE, CHANGELOG.md, requirements.txt
├── config/      settings, tools, severity, policies, authorization (.yaml)
├── modules/     reconnaissance, code_security, secrets, dependency_security, web_security,
│                api_security, mobile_security, database_security, container_security,
│                infrastructure_security, cloud_security, network_security, runtime_security
├── scripts/     detect_stack, inventory_project, check_tools, install_tools, run_audit,
│                normalize_results, generate_report (.py)
├── references/  owasp_top10, owasp_asvs, owasp_wstg, owasp_api_top10, owasp_masvs,
│                owasp_mastg, cwe_catalog, cvss_guide (.md)
├── schemas/     finding, audit, tool-result (.schema.json)
├── templates/   executive_report, technical_report, vulnerability_report, remediation_plan (.md)
├── tests/       fixtures, unit, integration, security
└── reports/     .gitkeep
```

## 6. Modo Guided

O Claude tem autonomia para analisar, planejar e recomendar, mas respeita pontos de aprovação
humana.

| Operação | Comportamento |
| --- | --- |
| Identificar tecnologias | Executar automaticamente |
| Analisar arquivos locais | Após autorização inicial do projeto |
| SAST e análise de dependências | Conforme escopo aprovado |
| Identificar segredos | Sem revelar valores encontrados |
| Analisar Docker e Terraform | Em modo de leitura |
| Testar APIs | Solicitar aprovação do alvo e dos testes |
| DAST em aplicações Web | Solicitar aprovação |
| Engenharia reversa mobile | Solicitar aprovação do APK/IPA e escopo |
| Exploração de vulnerabilidades | Aprovação específica e ambiente controlado |
| Modificar código | Nunca sem autorização |
| Corrigir infraestrutura | Nunca automaticamente |

Exemplo: *"Identifiquei uma aplicação com React, Node.js, PostgreSQL e Docker, e uma API REST
com JWT. Recomendo auditoria em seis frentes: análise estática, segredos, dependências, APIs,
banco de dados e containers."* O Claude apresenta o plano, explica os testes e aguarda a
autorização. Depois executa somente o escopo autorizado.

## 7. Padronização dos resultados

Campos de cada vulnerabilidade: ID, Title, Category, Severity (Critical, High, Medium, Low,
Informational), CVE, CWE, CVSS, File, Location, Evidence (protegida), Impact, Recommendation,
Tool, Status (Open, Confirmed, False Positive, Fixed, Retested).

Severidade: CVSS 4.0 quando aplicável, complementado pelo contexto do negócio.

Três situações distintas: **Detectado** (ferramenta apontou), **Confirmado** (evidência
suficiente) e **Não confirmado** (precisa de investigação). Assim um falso positivo não é
apresentado como vulnerabilidade comprovada.

## 8. Padrões e referências

OWASP Top 10, OWASP ASVS 5.0 (especialmente importante: transforma requisitos em verificações
concretas), OWASP WSTG, OWASP API Security, OWASP MASVS, OWASP MASTG, MITRE CWE e FIRST CVSS.

## 9. Roadmap

1. **Fase 1 — Fundação da Skill:** SKILL.md, identidade e responsabilidades, políticas de
   autorização, estrutura, inventário tecnológico, formato padrão de resultados.
2. **Fase 2 — Ferramentas e execução:** catálogo, instalador e verificador, adaptadores, SAST,
   Secret Scanning, SCA, normalização. Entrega: auditoria automatizada de código.
3. **Fase 3 — Web e APIs:** OWASP ZAP, Schemathesis, autenticação/autorização, cabeçalhos e
   configurações HTTP, validação de vulnerabilidades.
4. **Fase 4 — Mobile:** MobSF, JADX, Apktool, análise Android e iOS, checklist MASVS/MASTG.
5. **Fase 5 — Infraestrutura e Cloud:** Trivy, Checkov, Prowler, Kubescape; Docker, Terraform,
   Kubernetes; configurações de banco de dados.
6. **Fase 6 — Produção e Runtime:** Wazuh, Falco, monitoramento, logs, exposição e TLS.
7. **Fase 7 — Inteligência e relatórios:** correlação, redução de falsos positivos, relatórios
   executivo e técnico, plano de remediação, retestes.
8. **Fase 8 — Validação final:** apps vulneráveis de laboratório, testar todas as ferramentas,
   validar permissões, testar a segurança dos próprios scripts, documentar limitações.

Estimativa: 6 a 10 semanas para uma primeira versão abrangente (não é garantia de cobertura
profissional completa).

## 10. Estratégia técnica

| Decisão | Escolha |
| --- | --- |
| Scripts | Python (auxiliares em Bash e PowerShell) |
| Resultados | JSON e SARIF |
| Configuração | YAML |
| Relatórios | Markdown e HTML |
| Versionamento | GitHub |
| Execução | Claude Code |
| Containers | Docker, quando necessário |
| Testes | Pytest |
| Documentação | OWASP |

- O `SKILL.md` não contém toda a implementação: instruções, scripts e referências separados,
  com carregamento progressivo.
- Windows como ambiente principal, WSL2 para ferramentas Linux, Docker para isolamento,
  nenhuma dependência de serviço pago.
- Três ambientes: **Local** (código e dependências), **Laboratório** (testes dinâmicos em apps
  controladas) e **Produção** (auditoria autorizada, preferencialmente passiva).

## 11. Critérios da versão 1.0

Identificar tecnologias; selecionar ferramentas; verificar ferramentas e versões; analisar
código; identificar credenciais sem revelá-las; analisar dependências; Web e APIs; Android e
iOS; Docker, Terraform e Kubernetes; cloud; formato único; relatórios técnico e executivo;
recomendar correções; retestes; registrar todas as operações; respeitar o modo Guided; nunca
apresentar auditoria parcial como certificação.

## 12. Kit inicial de ferramentas

| Ferramenta | Prioridade |
| --- | --- |
| Semgrep CE, Gitleaks, OSV-Scanner, Trivy, OWASP ZAP, Checkov | Essencial |
| MobSF, Schemathesis, Prowler | Segunda etapa |
| Wazuh, Falco | Etapa avançada |

## 13. Ordem de construção

1. Criar a pasta principal. 2. SKILL.md. 3. Arquitetura de módulos. 4. Catálogo de
ferramentas. 5. Detector de tecnologias. 6. Primeiro módulo de auditoria. 7. Testar com
projeto real autorizado. 8. Evoluir para os demais módulos.

Comando principal no Claude Code: `/athos-security-audit`.
