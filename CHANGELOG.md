# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).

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
