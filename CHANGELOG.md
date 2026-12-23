# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).

## [0.2.0] - 2026-12-23 — Fase 2: Ferramentas e execução

### Adicionado
- Análise de dependências (SCA), operação `dependency_scan`: adaptadores **OSV-Scanner** e
  **Trivy** (`trivy fs`, só dependências). A mesma CVE no mesmo pacote vira um único achado,
  com CVE, CWE, CVSS (quando a versão da nota é inequívoca) e versão corrigida recomendada.
- Adaptador **Bandit** (SAST para Python, operação `sast`).
- `scripts/install_tools.py`: instalação guiada (winget/pip). Mostra o plano por padrão e só
  instala com `--yes` e ferramentas nomeadas; registra em `reports/install-log.jsonl`.
- `scripts/export_sarif.py` e `findings.sarif` em toda auditoria (SARIF 2.1.0).
- `detect_stack.py` reconhece manifestos/lockfiles (`dependency_manifest`), que acionam o SCA.
- Contrato de adaptadores: opcionais `OK_EXIT_CODES` e `sanitize_raw`.
- Relatório mostra o CVE de cada achado.
- Fixtures com saídas reais de OSV-Scanner 2.8.1, Trivy 0.77.0 e Bandit 1.9.4.

### Alterado
- Limitações do relatório passam a refletir as ferramentas que realmente rodaram.
- `check_tools.py` no Windows também procura no PATH atualizado do registro (ferramentas
  recém-instaladas pelo winget são achadas sem reabrir o terminal).
- Quando uma operação pertinente não está autorizada, a mensagem de bloqueio sugere `--operations`.
- Schema de finding aceita CVSS 3.0.

### Corrigido
- Arquivo de autorização com YAML inválido agora gera "BLOQUEADO" em vez de traceback.
- Saída bruta do Bandit é gravada sem os trechos de código (podem conter segredos).

## [0.1.0] - 2026-12-20 — Fase 1: Fundação

### Adicionado
- `SKILL.md` (`/athos-security-audit`) com regras do modo Guided e referências sob demanda.
- Configurações: `settings`, `tools` (catálogo com licenças), `severity`, `policies`, `authorization`.
- Schemas JSON: `finding`, `audit`, `tool-result`.
- `detect_stack.py`: inventário de linguagens, frameworks, bancos, infra, cloud, mobile e APIs.
- `check_tools.py`: verificação de ferramentas instaladas e versões (Windows/WSL2/Linux).
- `run_audit.py`: comandos `plan` e `run` com bloqueio por autorização e log de operações.
- Adaptadores Gitleaks (segredos, sempre mascarados) e Semgrep CE (SAST).
- Relatório técnico em Markdown.
- Referências OWASP Top 10:2025, CWE e CVSS.
- Testes Pytest com fixtures e saídas reais das ferramentas.
