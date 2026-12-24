# Segurança do próprio Athos (Fase 8b)

Uma ferramenta de segurança também precisa ser segura: ela lê projetos que não controla, roda
outros programas e guarda resultados sensíveis. Este documento registra como o Athos foi
verificado. Data: 2026-12-24, versão 0.10.0.

## 1. O Athos auditando o próprio código

Alvo: uma cópia limpa só com os arquivos versionados (`git archive HEAD`), sem a pasta
`reports/` (que guarda auditorias e autorizações fora do git). Operações: `secrets_scan`, `sast`,
`dependency_scan` e `iac_scan`, com todas as ferramentas. Duração: 1 min 7 s.

| Resultado | Quantidade |
| --- | --- |
| Apontamentos | 889 |
| Em arquivos de teste (laboratórios vulneráveis de propósito e `assert` dos testes) | 860 |
| No código do Athos | 29 |
| Segredos reais | **0** (os 15 do Gitleaks estão nos laboratórios) |
| Dependências do Athos vulneráveis | 0 |

Os 29 apontamentos no código do Athos, um por um:

| Apontamento | Onde | Decisão |
| --- | --- | --- |
| 21 avisos Low do Bandit sobre `subprocess` (B404/B603) | orquestração das ferramentas | **Esperado.** Todos os comandos são listas, sem `shell=True` (conferido à mão). |
| B610 (`extra` do Django) | `authorization.py:145` | **Falso positivo:** é uma função do Athos chamada `extra`. |
| B108 (pasta `/tmp`) | `mobsf_scan.py:30, 98` | **Falso positivo:** caminho dentro do container do MobSF, que roda sem rede. |
| B310 + Semgrep `dynamic-urllib` (mesma linha) | `semgrep_scan.py:54` | **Risco aceito:** download das regras do Semgrep, endereço fixo em HTTPS, nome validado antes (`p/...` ou `r/...`). |
| B314 (XML com ElementTree) | `mobile_check.py:69, 141` | **Corrigido:** o XML vem do projeto auditado; agora declarações de entidade são recusadas (inclusive no Info.plist). Sem isso, uma "bomba de entidades" era expandida. |
| Semgrep `non-literal-import` | `normalize_results.py:27` | **Corrigido:** só carrega adaptadores dentro de `modules.`, com nome válido. |

Observação: `requirements.txt` usa versões mínimas (`>=`), então o OSV-Scanner não tem versão
exata para conferir. As versões instaladas na máquina de desenvolvimento (PyYAML 6.0.4,
jsonschema 4.26.0, pytest 9.2.0, referencing 0.37.0 e dependências) foram conferidas à parte com
o OSV-Scanner (código de saída 0): nenhuma vulnerabilidade conhecida.

## 2. Revisão manual dos pontos sensíveis

| Ponto | O que foi conferido |
| --- | --- |
| Execução de programas | Nenhum `shell=True`, `os.system`, `os.popen`, `eval`, `exec` ou `pickle`. Todos os comandos são listas. |
| Leitura de YAML | Só `yaml.safe_load`. |
| Docker | Projeto e regras montados só leitura (`:ro`); Checkov, Semgrep e MobSF sem rede; a única pasta gravável é a saída temporária do Prowler; `~/.aws` só leitura; containers apagados no fim e marcados com o rótulo `athos=...`. |
| Valores vindos de aprovações | Regiões, serviços e perfis da AWS validados (só letras minúsculas, números e hífen); nome do conjunto de regras do Semgrep validado; nada vira opção de linha de comando (ex.: `--fixer`). |
| Caminhos | Alvo e pacote mobile têm de ficar dentro da pasta autorizada (`..` e caminhos externos recusados); o Docker cria pasta vazia para caminho inexistente, então os scripts conferem antes. |
| Segredos | Gitleaks com `--redact=100`; `redact()` em evidências, erros e títulos; saídas brutas limpas (sem trechos de código); testes conferem que o valor de segredos falsos não aparece em nenhum arquivo gerado. |
| Falhas silenciosas | Código de saída fora do esperado é falha, mesmo com arquivo gravado (bug visto no Juice Shop). |

## 3. Testes de "burlar o modo Guided" (`tests/security/`)

42 testes atacam pela porta da frente (`run_audit` e linha de comando). Em cada um, o Athos tem de
recusar **antes de executar qualquer ferramenta**, sem criar pasta de auditoria e sem gastar
aprovação explícita:

- projeto não autorizado, sem responsável, autorização vencida, outra pasta, `..` para subir de nível;
- operação fora do escopo; exploração e mudanças no código/infraestrutura (nunca rodam);
- `dast` na lista de operações sem a aprovação explícita com URL;
- URL de outra porta ou caminho, aprovação vencida, já usada, sem responsável, alvo externo sem
  `allow_external`, nome que imita `localhost`; aprovação de `dast` usada para `api_testing`;
  `api_testing` em produção; segunda execução com a mesma aprovação;
- pacote mobile trocado depois da aprovação (SHA-256) ou fora da pasta aprovada;
- perfil AWS que aponta para outra conta; regiões/serviços/perfil fora do formato (ex.: `--fixer`);
- arquivo de autorização inválido na linha de comando; configuração tentando carregar um módulo
  qualquer (`os`, `subprocess`);
- XML hostil: bomba de entidades, entidade externa (XXE), Info.plist com entidade.

**A suíte pega um desvio de verdade?** Com as checagens de autorização inicial e de URL
desligadas de propósito ("sabotagem"), 16 cenários falharam; o cenário de linha de comando chegou
a rodar ferramentas reais sobre o laboratório. Com o código normal, os 42 passam.
