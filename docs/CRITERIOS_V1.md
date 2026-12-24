# Critérios da versão 1.0 — checklist com evidências

Os critérios são os da seção 11 do [plano oficial](PLANO_OFICIAL.md). Cada um tem a evidência de
que foi cumprido e, quando houver, a limitação. Situação em 2026-12-24 (versão 0.10.0, lançada
como 1.0.0).

| # | Critério | Situação | Evidência | Limitação |
| --- | --- | --- | --- | --- |
| 1 | Identificar tecnologias | ✅ | `scripts/detect_stack.py`; no Juice Shop detectou TypeScript, Angular, Express, SQLite, Docker, compose, Terraform e OpenAPI | Heurística por arquivos e manifestos |
| 2 | Selecionar ferramentas | ✅ | `run_audit.py plan`: ferramentas por stack e por política de aprovação | — |
| 3 | Verificar ferramentas e versões | ✅ | `scripts/check_tools.py`; a versão de cada ferramenta vai para o `findings.json` e para o relatório | — |
| 4 | Analisar código | ✅ | Semgrep CE (Docker, sem rede) e Bandit; Juice Shop: 26% dos trechos vulneráveis marcados encontrados na linha ([VALIDACAO](VALIDACAO.md)) | Falhas de lógica e fluxos entre arquivos ficam de fora |
| 5 | Identificar credenciais sem revelá-las | ✅ | Gitleaks com `--redact=100`, `redact()` e testes que procuram o valor do segredo falso em todos os arquivos gerados | Modo `dir` não olha o histórico do git (configurável) |
| 6 | Analisar dependências | ✅ | OSV-Scanner + Trivy unificados; Juice Shop: todas as bibliotecas vulneráveis de propósito encontradas | Versão vulnerável ≠ falha explorável; precisa de internet |
| 7 | Web e APIs | ✅ parcial | Cabeçalhos HTTP (embutido), ZAP passivo e Schemathesis só leitura, com aprovação explícita de uso único | SPA: o spider do ZAP enxerga pouco; sem scan ativo, sem testes autenticados, sem TLS |
| 8 | Android e iOS | ✅ parcial | Manifestos (embutido) e MobSF estático sem rede; laboratório Android/iOS | Sem análise dinâmica; IPA real não testado |
| 9 | Docker, Terraform e Kubernetes | ✅ | Trivy config, Checkov, Kubescape e verificação de docker-compose, com catálogo de equivalências | Imagens prontas (`trivy image`) ainda não |
| 10 | Cloud | ✅ parcial | Prowler (Docker) somente leitura, testado numa conta AWS de laboratório real; conferência da conta antes do scan | Só AWS |
| 11 | Formato único | ✅ | `schemas/` (finding, audit, tool-result) validados em toda auditoria; exportação SARIF | — |
| 12 | Relatórios técnico e executivo | ✅ | `report.md`, `executive.md`, `remediation-plan.md`, `retest.md` | Só Markdown (HTML ficou para depois) |
| 13 | Recomendar correções | ✅ | Plano de remediação (ações P1–P4, uma ação por pacote/problema, correção-padrão por tipo de falha) | Recomendações automáticas: conferir antes de aplicar |
| 14 | Retestes | ✅ | `run --baseline`: corrigidos / continuam / novos / não verificados | "Corrigido" só se a ferramenta rodou |
| 15 | Registrar todas as operações | ✅ | `audit-log.jsonl` em toda auditoria (início, ferramentas, aprovações usadas, triagem, reteste, fim) | — |
| 16 | Respeitar o modo Guided | ✅ | `config/policies.yaml`; 42 testes de "burlar o Guided" em `tests/security/`, conferidos por sabotagem ([SEGURANCA](SEGURANCA.md)) | — |
| 17 | Nunca apresentar auditoria parcial como certificação | ✅ | Aviso em todos os relatórios; limitações por ferramenta e por escopo; testes conferem o aviso | — |

**Resultado:** 17 de 17 critérios cumpridos, 3 deles parcialmente (web/API, mobile, cloud), com as
limitações documentadas em [LIMITACOES](LIMITACOES.md).

## Fora da versão 1.0 (decisões registradas)

- Fase 6 (Wazuh, Falco, Suricata, Zeek): monitoramento contínuo, não auditoria (decisão de 2026-12-20).
- Scan ativo do ZAP e exploração de falhas: exigem aprovação `specific` e ambiente controlado.
- Análise mobile dinâmica (emulador/Frida), testes autenticados, TLS (testssl.sh), AJAX spider,
  imagens Docker prontas, outras clouds, relatórios em HTML.

## Decisão

Lançar a versão **1.0.0** era decisão do responsável pelo projeto: o Oscar aprovou o lançamento
em 2026-12-24, com os 17 critérios cumpridos (3 parcialmente) e as limitações documentadas.
