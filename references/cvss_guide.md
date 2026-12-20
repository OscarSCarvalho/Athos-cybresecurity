# Guia de severidade (CVSS 4.0 + contexto)

Fonte oficial: https://www.first.org/cvss/v4.0/

## Faixas
| Severidade | CVSS | Leitura prática |
| --- | --- | --- |
| Critical | 9.0 – 10.0 | Exploração remota, sem autenticação, impacto total. Corrigir já. |
| High | 7.0 – 8.9 | Exploração viável com impacto sério (dados, contas, execução de código). |
| Medium | 4.0 – 6.9 | Exige condições específicas ou tem impacto limitado. |
| Low | 0.1 – 3.9 | Difícil de explorar ou impacto mínimo. |
| Informational | 0.0 | Boa prática / observação, sem risco direto. |

## Regras do Athos
1. A severidade inicial vem do mapeamento da ferramenta (`config/severity.yaml`).
2. Claude pode **subir ou descer** a severidade com justificativa escrita, considerando:
   exposição (internet vs. rede interna), dados envolvidos, autenticação necessária e
   existência de controles compensatórios.
3. Segredo exposto começa como **High**; vira **Critical** se for de produção com acesso
   amplo (ex.: chave de cloud com permissão administrativa).
4. Quando houver CVE com pontuação oficial, registre `cvss.score`, `cvss.version` e o vetor.
