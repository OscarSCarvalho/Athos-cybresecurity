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

**Fase 1 (Fundação) concluída em 2026-12-20, versão 0.1.0.**

Pendente com o Oscar no GitHub:
- [ ] Trocar a branch padrão para `main` (Settings → General → Default branch → ⇄).
- [ ] Apagar a branch `master` (tem o mesmo conteúdo da `main`).
- [ ] Revisar as decisões da Fase 1 listadas abaixo e dizer se quer mudar alguma.

## Status por fase

| Fase | Status | Entrega |
| --- | --- | --- |
| 1. Fundação | ✅ Concluída (2026-12-20) | Skill inicial + Gitleaks e Semgrep ponta a ponta |
| 2. Ferramentas e execução | ⏳ Próxima | SCA (OSV-Scanner/Trivy), instalador, Bandit, SARIF |
| 3. Web e APIs | ⬜ Não iniciada | ZAP, Schemathesis, cabeçalhos HTTP |
| 4. Mobile | ⬜ Não iniciada | MobSF, JADX, Apktool, MASVS |
| 5. Infra e Cloud | ⬜ Não iniciada | Trivy, Checkov, Prowler, Kubescape |
| 6. Produção e Runtime | ⬜ Não iniciada | Wazuh, Falco (sugestão: deixar fora da v1.0) |
| 7. Inteligência e relatórios | ⬜ Não iniciada | Relatório executivo, correlação, reteste |
| 8. Validação final | ⬜ Não iniciada | Laboratório vulnerável, critérios de aceite |

## O que existe hoje (Fase 1)

| Item | Onde |
| --- | --- |
| Instruções da Skill (modo Guided) | `SKILL.md` |
| Configurações | `config/settings.yaml`, `tools.yaml`, `severity.yaml`, `policies.yaml`, `authorization.yaml` |
| Formato único de resultados | `schemas/finding.schema.json`, `audit.schema.json`, `tool-result.schema.json` |
| Inventário tecnológico | `scripts/detect_stack.py` |
| Verificação de ferramentas | `scripts/check_tools.py` |
| Orquestração (`plan` e `run`) | `scripts/run_audit.py` |
| Normalização e relatório | `scripts/normalize_results.py`, `scripts/generate_report.py`, `templates/technical_report.md` |
| Adaptadores | `modules/secrets/gitleaks_adapter.py`, `modules/code_security/semgrep_adapter.py` |
| Referências | `references/owasp_top10.md`, `cwe_catalog.md`, `cvss_guide.md` |
| Testes (66) | `tests/` — rodar com `python -m pytest` |

Fluxo: `run_audit.py plan <pasta>` (automático) → aprovação do usuário → autorização gravada em
`reports/authorizations/<projeto>.yaml` → `run_audit.py run <pasta> --authorization ...` →
`reports/<auditoria>/` com `report.md`, `findings.json`, `raw/` e `audit-log.jsonl`.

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

## Próximos passos (Fase 2)

1. Adaptador **OSV-Scanner** (SCA) e depois **Trivy** para dependências.
2. **Bandit** para projetos Python.
3. `scripts/install_tools.py`: instalação guiada (winget no Windows, pip/binário no WSL2),
   sempre pedindo aprovação.
4. Exportar resultados também em **SARIF**.
5. Testar a auditoria completa contra o OWASP Juice Shop.

## Observações técnicas

- O Semgrep ignora pastas `tests/` por padrão; os testes copiam o app vulnerável para uma
  pasta temporária.
- No Windows, Semgrep roda melhor no WSL2.
- O nome real do repositório é `Athos-cybresecurity` (com "cybre"); o plano original usava
  `athos-cybersecurity-engine`. Renomear é opcional.

## Diário

### 2026-12-20
- Oscar enviou o plano oficial completo (registrado em `docs/PLANO_OFICIAL.md`).
- Proposta aceita: começar pela Fase 1 enxuta.
- Repositório criado vazio. Fase 1 implementada: SKILL.md, configs, schemas, detect_stack,
  check_tools, run_audit, adaptadores Gitleaks e Semgrep, relatório Markdown, 66 testes.
- Teste real com Gitleaks 8.30 e Semgrep 1.190 num app vulnerável: 1 segredo e 2 injeções
  encontrados, e o valor do segredo não aparece em nenhum arquivo gerado.
- Branches: o PR 1 fechou quando a branch de trabalho foi renomeada para `master`. O código foi
  colocado na `main`, que deve ser a padrão.
- Criado este MEMORY.md e o CLAUDE.md com a rotina de leitura e atualização.
