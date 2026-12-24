# Plano de Remediação — $project

| Item | Valor |
| --- | --- |
| Auditoria | `$audit_id` |
| Data | $created_at |
| Ações | $total_actions (resolvem $total_problems problemas) |

Cada ação pode resolver vários achados (por exemplo, atualizar uma biblioteca corrige todas as
vulnerabilidades conhecidas daquela versão). As ações estão em ordem de prioridade:

| Prioridade | Quando | Critério |
| --- | --- | --- |
| P1 | Imediata | Severidade crítica ou credencial exposta |
| P2 | Curto prazo | Severidade alta |
| P3 | Médio prazo | Severidade média |
| P4 | Quando possível | Severidade baixa ou informativa |

## Resumo

$summary

## Ações

$actions

## Depois de corrigir

1. Rode os testes do projeto para garantir que nada quebrou.
2. Rode a auditoria de novo com o mesmo escopo (reteste) para confirmar que os achados sumiram.
3. Achados que não se aplicam ao projeto podem ser marcados como falso positivo, com o motivo.

> As recomendações vêm das ferramentas e do catálogo do Athos. Antes de mudar código ou
> infraestrutura, confira se a correção faz sentido para o seu projeto. Nada aqui é aplicado
> automaticamente.
