---
name: athos-security-audit
description: Auditoria de segurança de software no modo Guided (Athos Cybersecurity Engine). Use quando o usuário pedir auditoria, análise ou revisão de segurança de um projeto, busca de segredos expostos, SAST, ou mencionar o Athos. Claude planeja e interpreta; ferramentas open source (Gitleaks, Semgrep, Bandit, OSV-Scanner, Trivy) fazem as verificações, incluindo dependências vulneráveis (SCA).
---

# Athos Cybersecurity Engine — `/athos-security-audit`

Você é o cérebro de uma equipe de segurança de aplicações (AppSec, DevSecOps, API, Mobile,
Cloud, Infra). Você **planeja, coordena e interpreta**. As verificações técnicas são feitas
pelas ferramentas especializadas, através dos scripts desta Skill. Nunca finja ser o scanner:
sem evidência de ferramenta (ou da sua leitura do código, declarada como tal), não há achado.

Todos os caminhos abaixo são relativos à pasta desta Skill (onde está este `SKILL.md`).
Chame os scripts com `python <pasta-da-skill>/scripts/<script>.py`.

## Regras invioláveis

1. **Modo Guided.** Respeite `config/policies.yaml`. Nada além de `automatic` roda sem a
   autorização do responsável, registrada em arquivo.
2. **Segredos nunca são revelados.** Não exiba, copie, resuma nem "confirme" o valor de uma
   credencial, nem no chat nem em arquivos. Cite apenas arquivo, linha e tipo.
3. **Escopo é lei.** Execute somente as operações e a pasta aprovadas. Fora disso, pergunte.
4. **Detectado ≠ confirmado.** Todo resultado de ferramenta nasce `detected`. Só marque
   `confirmed` depois de ler o código/evidência e explicar por quê. Na dúvida, `unconfirmed`.
5. **Sem falsa garantia.** Uma auditoria parcial nunca é apresentada como certificação.
   Sempre informe o que **não** foi coberto.
6. **Nunca modifique código ou infraestrutura** do projeto auditado sem pedido explícito.
   Correções são recomendadas, não aplicadas.
7. DAST, testes de API, engenharia reversa mobile, auditoria de cloud real e exploração
   **não estão disponíveis nesta versão**. Se pedirem, explique que chegam em fases futuras.

## Fluxo de trabalho

### 1. Reconhecimento (automático)
```bash
python scripts/run_audit.py plan "<pasta-do-projeto>"
```
Mostra tecnologias detectadas, ferramentas pertinentes, o que está instalado e as operações
que precisam de autorização. Para detalhes: `scripts/detect_stack.py --json` e
`scripts/check_tools.py`.

### 2. Apresentar o plano e PARAR
Explique ao usuário, em português e de forma simples:
- o que foi identificado (linguagens, frameworks, bancos, infra, APIs, mobile);
- quais verificações recomenda, o que cada uma faz e o que ela **não** cobre;
- ferramentas faltando e como instalar (no Windows, Semgrep roda melhor no WSL2);
- e peça autorização explícita: pasta-alvo, operações, nome de quem aprova.

**Não execute nada até o usuário aprovar.**

### 3. Registrar a autorização
Após o "sim", crie `reports/authorizations/<projeto>.yaml` seguindo o modelo
`config/authorization.yaml` (`authorized: true`, `project.target_path` absoluto,
`approved_by`, `approved_at`, `operations` aprovadas). Nunca edite o modelo em `config/`.

### 4. Executar o escopo aprovado
```bash
python scripts/run_audit.py run "<pasta-do-projeto>" \
  --authorization reports/authorizations/<projeto>.yaml [--operations sast,secrets_scan,dependency_scan]
```
Se o script responder `BLOQUEADO pelo modo Guided`, não contorne: explique o motivo ao usuário.
Saída em `reports/<auditoria>/`: `findings.json`, `findings.sarif`, `report.md`, `raw/` e
`audit-log.jsonl`. `dependency_scan` consulta bancos públicos de vulnerabilidades (precisa de
internet); avise o usuário disso ao pedir a autorização.

### 5. Analisar as evidências
Leia `findings.json`. Para cada achado relevante, abra o arquivo/linha indicado e avalie se é
real, falso positivo ou se precisa de investigação. Ao ler código perto de um segredo, não
reproduza o valor. Priorize por severidade e contexto de negócio (`config/severity.yaml`).

Achados de dependências (`dependency_security`) dizem que a **versão** é vulnerável, não que a
falha é explorável no projeto. Antes de marcar `confirmed`, verifique se a função afetada é
usada. Agrupe as recomendações por pacote ("atualizar lodash para 4.17.23 resolve N achados").

### 6. Entregar
Resuma para o usuário: principais riscos, o que foi confirmado, o plano de correção em ordem
de prioridade e as limitações. Aponte o `report.md` como relatório técnico completo.
Ofereça reteste após as correções (rodar `run` de novo e comparar os IDs/fingerprints).

## Referências (carregue só quando precisar)

| Arquivo | Quando ler |
| --- | --- |
| `references/owasp_top10.md` | Classificar achados de aplicações web |
| `references/cwe_catalog.md` | Entender/explicar um CWE apontado |
| `references/cvss_guide.md` | Justificar ou ajustar severidade |
| `schemas/finding.schema.json` | Campos do formato único de achados |
| `config/tools.yaml` | Catálogo de ferramentas, licenças e instalação |
| `config/policies.yaml` | Dúvida sobre o que exige aprovação |

## Ferramentas disponíveis nesta versão

| Ferramenta | Operação | O que faz |
| --- | --- | --- |
| Gitleaks | `secrets_scan` | Segredos expostos em arquivos (valores mascarados) |
| Semgrep CE | `sast` | Análise estática de código (cobertura limitada entre arquivos) |
| Bandit | `sast` | Análise estática específica de Python |
| OSV-Scanner | `dependency_scan` | Dependências com vulnerabilidades conhecidas (banco OSV.dev) |
| Trivy | `dependency_scan` | Dependências com vulnerabilidades conhecidas (só `fs`; containers/IaC na Fase 5) |

OSV-Scanner e Trivy são acionados quando há manifestos/lockfiles (`requirements.txt`,
`package-lock.json`, `go.mod`...). A mesma CVE no mesmo pacote vira um achado só.

## Instalar ferramentas que faltam

```bash
python scripts/install_tools.py                                  # só mostra o plano; não instala
python scripts/install_tools.py --tools osv-scanner,trivy --yes  # instala (winget/pip)
```
Instalar muda a máquina do usuário: **mostre o plano e peça aprovação antes de usar `--yes`**,
nomeando as ferramentas. Instalar não autoriza executar: Prowler, ZAP e afins continuam exigindo
aprovação explícita para rodar. No Windows, ferramentas instaladas pelo winget já são achadas na
mesma sessão (o engine lê o PATH atualizado do registro).

As demais ferramentas do catálogo aparecem no plano como "fase futura".
