# MEMORY.md — Diário e estado do projeto Athos

> **Leia este arquivo antes de começar qualquer sessão de trabalho**, e atualize-o ao final
> (seções "Onde paramos", "Próximos passos" e "Diário"). O plano completo original está em
> [`docs/PLANO_OFICIAL.md`](docs/PLANO_OFICIAL.md).

## Resumo do projeto

Athos Cybersecurity Engine: uma Skill do Claude Code (`/athos-security-audit`) para auditoria
de segurança de software. O Claude planeja, coordena e interpreta. Ferramentas gratuitas e open
source fazem as verificações. Execução no **modo Guided**: nada sensível roda sem autorização
humana registrada.

- Responsável: Oscar (Senhor Oscar)
- Repositório: https://github.com/OscarSCarvalho/Athos-cybresecurity
- Branch principal: `main`
- Ambiente: Windows + WSL2/Docker. Python, YAML, JSON/SARIF, Pytest.
- Preferências: tudo em português, soluções simples, entregas pequenas e testadas.

## Onde paramos

**Fase 2 (Ferramentas e execução) concluída em 2026-12-23, versão 0.2.0.** Merge do PR #2
(branch `fase-2-sca`) na `main` feito pelo Oscar em 2026-12-23 (commit `ec14e28`).

- [x] Branch padrão trocada para `main`.
- [ ] Oscar: revisar as decisões da Fase 1 listadas abaixo e dizer se quer mudar alguma.
- [x] Branch `fase-2-sca` enviada e PR #2 com merge na `main`.
- [ ] Teste contra o OWASP Juice Shop: adiado por decisão do Oscar (2026-12-23).

## Status por fase

| Fase | Status | Entrega |
| --- | --- | --- |
| 1. Fundação | ✅ Concluída (2026-12-20) | Skill inicial + Gitleaks e Semgrep ponta a ponta |
| 2. Ferramentas e execução | ✅ Concluída (2026-12-23, PR #2) | SCA (OSV-Scanner/Trivy), instalador, Bandit, SARIF |
| 3. Web e APIs | ⏳ Próxima | ZAP, Schemathesis, cabeçalhos HTTP |
| 4. Mobile | ⬜ Não iniciada | MobSF, JADX, Apktool, MASVS |
| 5. Infra e Cloud | ⬜ Não iniciada | Trivy, Checkov, Prowler, Kubescape |
| 6. Produção e Runtime | ⬜ Não iniciada | Wazuh, Falco (sugestão: deixar fora da v1.0) |
| 7. Inteligência e relatórios | ⬜ Não iniciada | Relatório executivo, correlação, reteste |
| 8. Validação final | ⬜ Não iniciada | Laboratório vulnerável, critérios de aceite |

## O que existe hoje (Fases 1 e 2)

| Item | Onde |
| --- | --- |
| Instruções da Skill (modo Guided) | `SKILL.md` |
| Configurações | `config/settings.yaml`, `tools.yaml`, `severity.yaml`, `policies.yaml`, `authorization.yaml` |
| Formato único de resultados | `schemas/finding.schema.json`, `audit.schema.json`, `tool-result.schema.json` |
| Inventário tecnológico | `scripts/detect_stack.py` |
| Verificação de ferramentas | `scripts/check_tools.py` |
| Instalação guiada | `scripts/install_tools.py` (plano por padrão; `--tools X --yes` instala) |
| Orquestração (`plan` e `run`) | `scripts/run_audit.py` |
| Normalização e relatório | `scripts/normalize_results.py`, `scripts/generate_report.py`, `scripts/export_sarif.py`, `templates/technical_report.md` |
| Adaptadores | `modules/secrets/gitleaks_adapter.py`, `modules/code_security/semgrep_adapter.py` e `bandit_adapter.py`, `modules/dependency_security/osv_scanner_adapter.py` e `trivy_adapter.py` |
| Referências | `references/owasp_top10.md`, `cwe_catalog.md`, `cvss_guide.md` |
| Testes (98) | `tests/` — rodar com `python -m pytest` |

Fluxo: `run_audit.py plan <pasta>` (automático) → aprovação do usuário → autorização gravada em
`reports/authorizations/<projeto>.yaml` → `run_audit.py run <pasta> --authorization ...` →
`reports/<auditoria>/` com `report.md`, `findings.json`, `findings.sarif`, `raw/` e `audit-log.jsonl`.

## Decisões tomadas

| Data | Decisão | Motivo |
| --- | --- | --- |
| 2026-12-20 | Claude é o cérebro; ferramentas fazem os scans | Resultados confiáveis e auditáveis |
| 2026-12-20 | Fase 1 enxuta: só Gitleaks + Semgrep de ponta a ponta | Validar a arquitetura antes de expandir |
| 2026-12-20 | Pastas de módulos só quando o módulo for implementado | Evitar pastas vazias |
| 2026-12-20 | Licença MIT | Padrão simples (pode mudar) |
| 2026-12-20 | Semgrep usa `p/default` (precisa internet); testes usam regras locais | Rodar testes offline |
| 2026-12-20 | Gitleaks sempre com `--redact=100`; segredos nunca copiados para resultados | Regra inviolável |
| 2026-12-20 | Operações `explicit`/`specific` nunca rodam pelo `run_audit.py` | Modo Guided |
| 2026-12-20 | Prowler = operação `cloud_audit` com aprovação explícita | Acessa contas reais |
| 2026-12-20 | Autorização por projeto em `reports/authorizations/` (fora do git) | Não versionar dados de auditoria |
| 2026-12-20 | Sugestão: Wazuh, Falco, Suricata e Zeek fora da v1.0 | São monitoramento contínuo, não auditoria |
| 2026-12-20 | Testar cedo com app vulnerável (ex.: OWASP Juice Shop) | Não esperar a Fase 8 |
| 2026-12-23 | Juice Shop adiado para depois da Fase 2 | Decisão do Oscar |
| 2026-12-23 | OSV-Scanner e Trivy rodam juntos; mesma CVE no mesmo pacote/manifesto = 1 achado | Fontes diferentes se complementam sem duplicar |
| 2026-12-23 | Trivy só faz dependências (`fs --scanners vuln`) na Fase 2 | Containers/IaC são escopo da Fase 5 |
| 2026-12-23 | SCA é acionado por manifesto/lockfile (`dependency_manifest`), não por linguagem | Sem manifesto não há o que analisar |
| 2026-12-23 | CVSS do OSV só é preenchido quando a versão da nota é inequívoca | Não inventar dado; a nota vai para a evidência |
| 2026-12-23 | Instalador: plano por padrão; instala só com `--yes` + `--tools` nomeadas | Modo Guided; instalar muda a máquina |
| 2026-12-23 | Instalar uma ferramenta não autoriza executá-la | Prowler/ZAP seguem com aprovação explícita |
| 2026-12-23 | Operação pertinente não autorizada continua bloqueando a auditoria inteira (sugere `--operations`) | Manter o comportamento estrito da Fase 1 |
| 2026-12-23 | Fixtures de SCA são saídas reais encurtadas; manifestos vulneráveis só em pastas temporárias nos testes | Evitar alertas do Dependabot no repositório |

## Próximos passos

1. **Fase 3 (Web e APIs):** OWASP ZAP (baseline passivo primeiro), Schemathesis e checagem de
   cabeçalhos HTTP. Todas `explicit`: precisam de fluxo próprio de aprovação a cada execução.
2. Teste completo contra o OWASP Juice Shop (adiado).
3. Opcional: SCA offline (`osv-scanner --offline-vulnerabilities` com banco local).

## Observações técnicas

- O Semgrep ignora pastas `tests/` por padrão; os testes copiam o app vulnerável para uma
  pasta temporária.
- No Windows, Semgrep roda melhor no WSL2.
- O nome real do repositório é `Athos-cybresecurity` (com "cybre"); o plano original usava
  `athos-cybersecurity-engine`. Renomear é opcional.
- Na máquina do Oscar o repositório está em `C:\Projetos\athos_Cybersecurity\Athos-cybresecurity`;
  a pasta-mãe é outro repo git vazio (branch `master`) e não deve receber commits.
- Ambiente em 2026-12-23: sem WSL2 e sem Docker. Instalados via winget: Gitleaks 8.30.1,
  OSV-Scanner 2.8.1, Trivy 0.77.0. Bandit 1.9.4 via pip. Semgrep ausente (precisa de WSL2).
- OSV-Scanner: sai com 1 quando acha vulnerabilidades e com 128 (sem arquivo de saída) quando
  não há manifestos. Para `requirements.txt` ele resolve dependências indiretas pela internet.
- OSV normaliza versões (`5.3` vira `5.3.0`); por isso a versão não entra no fingerprint de SCA.

## Diário

### 2026-12-20
- Oscar enviou o plano oficial completo (registrado em `docs/PLANO_OFICIAL.md`).
- Proposta aceita: começar pela Fase 1 enxuta.
- Repositório criado vazio. Fase 1 implementada: SKILL.md, configs, schemas, detect_stack,
  check_tools, run_audit, adaptadores Gitleaks e Semgrep, relatório Markdown, 66 testes.
- Teste real com Gitleaks 8.30 e Semgrep 1.190 num app vulnerável: 1 segredo e 2 injeções
  encontrados, e o valor do segredo não aparece em nenhum arquivo gerado.
- Branches: o PR 1 fechou quando a branch de trabalho foi renomeada para `master`. O código foi
  colocado na `main`, que agora é a padrão.
- Criado este MEMORY.md e o CLAUDE.md com a rotina de leitura e atualização.

### 2026-12-23
- Início: 66 testes (65 passaram, 1 pulado por falta de Gitleaks/Semgrep). Plano da Fase 2
  aprovado pelo Oscar; Juice Shop fica para depois.
- Instalados via winget (com aprovação): OSV-Scanner, Trivy e Gitleaks.
- Branch `fase-2-sca`: adaptadores OSV-Scanner, Trivy e Bandit; `install_tools.py`;
  `export_sarif.py`; detecção de manifestos no `detect_stack`; limitações dinâmicas no relatório.
- Correções achadas no caminho: autorização com YAML inválido dava traceback; projeto só com
  `requirements.txt` não acionava o SCA; saída bruta do Bandit trazia trechos de código.
- Teste real num projeto sintético (lodash 4.17.15, pyyaml 5.3, requests 2.19.1 + app.py):
  32 achados (2 Critical); Trivy repetiu 12 achados do OSV, unificados; segredo do app de
  teste ausente de todos os arquivos gerados.
- Final: 98 testes (97 passaram, 1 pulado: execução real do Semgrep).
- PR #2 aberto e com merge na `main` pelo Oscar (commit `ec14e28`); testes na `main`: 97
  passaram, 1 pulado. MEMORY.md atualizado via PR próprio (branch `memory-fase-2-merge`).
