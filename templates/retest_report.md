# Reteste de Segurança — $project

| Item | Valor |
| --- | --- |
| Auditoria anterior | `$baseline_id` ($baseline_created_at) |
| Auditoria atual (reteste) | `$audit_id` ($created_at) |

| Situação | Apontamentos |
| --- | --- |
| ✅ Corrigidos | $fixed_n |
| ⏳ Continuam abertos | $still_n |
| 🆕 Novos | $new_n |
| ❔ Não verificados | $not_verified_n |

Como ler:

- **Corrigido:** estava na auditoria anterior, não apareceu agora, e a ferramenta que o encontrou
  rodou com sucesso. Confira se foi uma correção de verdade (e não, por exemplo, um arquivo
  removido ou excluído da análise).
- **Continua aberto:** apareceu de novo. Os achados são casados pela impressão digital e, se ela
  mudar, pela ferramenta + regra + arquivo, sem depender da linha (corrigir o código muda as linhas).
- **Novo:** não estava na auditoria anterior. Se a ferramenta nem tinha rodado antes, o achado
  pode ser antigo.
- **Não verificado:** estava na anterior, mas a ferramenta que o encontrou não rodou agora (fora
  do escopo, falhou ou não está instalada). A ausência dele não prova nada.

## ✅ Corrigidos

$fixed

## ⏳ Continuam abertos

$still_open

## 🆕 Novos

$new

## ❔ Não verificados

$not_verified

> O reteste compara resultados de ferramentas automáticas. Ele não substitui testar a correção
> no próprio sistema, nem é uma certificação de segurança.
