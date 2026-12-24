# Relatório Técnico de Segurança — Athos Cybersecurity Engine

| Item | Valor |
| --- | --- |
| Auditoria | `$audit_id` |
| Projeto | `$target` |
| URL testada (DAST/API) | $target_url |
| Pacote mobile analisado | $target_file |
| Conta cloud auditada | $cloud |
| Data | $created_at |
| Aprovado por | $approved_by ($approved_at) |
| Ambiente | $environment |
| Escopo executado | $operations |
| Versão do engine | $engine_version |
| Reteste em relação a | $baseline |

> **Aviso:** esta é uma auditoria automatizada e parcial, limitada ao escopo acima.
> Ela **não** é uma certificação de segurança. Todo achado começa como *detectado* e
> precisa de análise das evidências antes de ser tratado como *confirmado*.

## 1. Tecnologias identificadas

$stack

## 2. Resumo

$summary

## 3. Ferramentas executadas

$tools

## 4. Achados

$findings

## 5. Achados triados

$triaged

## 6. Limitações

$limitations

## 7. Próximos passos

1. Revisar cada problema e registrar a decisão (falso positivo, confirmado ou risco aceito) com
   `python scripts/triage.py add <findings.json> --id <ID> --status ... --reason ... --by ...`.
2. Rotacionar imediatamente qualquer credencial apontada pelo Gitleaks.
3. Atualizar as dependências vulneráveis para a versão corrigida indicada e rodar os testes do projeto.
4. Corrigir por ordem de severidade e rodar a auditoria de novo com `--baseline` (reteste).
5. Evidências brutas e o log de operações estão na pasta desta auditoria (`raw/` e `audit-log.jsonl`).
   O arquivo `findings.sarif` pode ser aberto no VS Code (SARIF Viewer) ou enviado ao GitHub Code Scanning.
