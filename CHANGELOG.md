# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).

## [1.0.0] - 2026-12-24 — Primeira versão estável

Lançamento aprovado pelo Oscar. Mesmo código da 0.10.0; esta entrada marca a versão 1.0.

- Os 17 critérios da v1.0 do plano oficial estão cumpridos, com evidências em
  `docs/CRITERIOS_V1.md` (web/API, mobile e cloud parcialmente; limitações em `docs/LIMITACOES.md`).
- Validado contra o OWASP Juice Shop (`docs/VALIDACAO.md`) e contra o próprio código
  (`docs/SEGURANCA.md`); 375 testes, incluindo 42 de "burlar o modo Guided".
- Fora da v1.0 (decisões registradas): Fase 6 (Wazuh, Falco, Suricata, Zeek), scan ativo e
  exploração, análise mobile dinâmica, testes autenticados, TLS, AJAX spider, outras clouds,
  relatórios em HTML.

## [0.10.0] - 2026-12-24 — Fase 8b: Segurança do próprio Athos e critérios da v1.0

### Adicionado
- `docs/SEGURANCA.md`: o Athos auditando o próprio código (cópia limpa via `git archive`):
  889 apontamentos, 860 nos laboratórios de teste, 29 no código do Athos analisados um a um,
  nenhum segredo real nem dependência vulnerável; revisão manual dos pontos sensíveis.
- `tests/security/`: 42 testes de "burlar o modo Guided" pela porta da frente (`run_audit` e
  linha de comando): em todos, recusa antes de executar qualquer ferramenta, sem criar pasta e
  sem gastar aprovação. Conferidos por sabotagem (com as checagens desligadas, 16 falham).
- `docs/CRITERIOS_V1.md` (17 critérios do plano oficial com evidência) e `docs/LIMITACOES.md`.

### Corrigido
- XML do projeto auditado (AndroidManifest, Network Security Config, Info.plist) com
  declaração de entidade agora é recusado: uma "bomba de entidades" era expandida.
- A configuração só pode carregar adaptadores dentro de `modules.` (antes, qualquer módulo).

## [0.9.0] - 2026-12-24 — Fase 8a: Validação contra o OWASP Juice Shop

### Adicionado
- `docs/VALIDACAO.md`: resultado do Athos contra o OWASP Juice Shop v20.5.0 (código-fonte e
  aplicação rodando só em 127.0.0.1): 475 apontamentos, 26% dos trechos vulneráveis marcados
  encontrados na linha, bibliotecas vulneráveis de propósito encontradas, limitações medidas.
- `scripts/validate_lab.py`: gabarito de laboratório a partir das marcações `vuln-code-snippet`
  (linha / trecho / não detectado / fora do alcance).
- Achados em arquivos de teste/exemplo ganham `context: test` (`is_test_path` em `common.py`):
  continuam no relatório, mas vêm por último no plano de ações e ficam fora dos "principais
  riscos" e das "primeiras ações" do executivo quando há outros.

### Corrigido
- **Código de saída de erro com arquivo gravado era tratado como sucesso.** O OSV-Scanner sem
  acesso ao OSV.dev saiu com 127 e gravou `{"results": []}`, e a auditoria dizia "0 achados".
  Agora qualquer código fora de `OK_EXIT_CODES` é falha (ZAP: 0 e 2).
- Relatório executivo: os "principais riscos" eram o mesmo problema em várias cópias de arquivo;
  agora são riscos diferentes, com "+N outros locais", e dependências agrupadas por pacote.
- O plano dizia que `cloud_audit` precisa de "URL do alvo" e não explicava que audita uma conta
  real; texto corrigido.
- "1 deles foram apontados…" no executivo.

## [0.8.0] - 2026-12-24 — Fase 7b: Triagem de falsos positivos e reteste

### Adicionado
- **Triagem** (`scripts/triage.py` com `list`, `add` e `apply`): decisões humanas em
  `reports/triage/<projeto>.yaml` (fora do git): `false_positive`, `confirmed` ou `accepted_risk`,
  com motivo, responsável e data obrigatórios e validade opcional (`expires_at`). Aplicadas
  automaticamente nas auditorias seguintes do projeto (`run --triage` muda o arquivo). A decisão
  sobre um achado vale para o grupo inteiro da correlação. Decisões vencidas são ignoradas e
  listadas para revisão. Falso positivo e risco aceito saem da contagem e do plano de ações, mas
  continuam na seção "Achados triados" do relatório técnico. Novo status `Accepted Risk`.
- **Reteste** (`run --baseline <auditoria anterior>`, `scripts/retest.py`, `retest.md`):
  corrigidos, continuam, novos e não verificados. "Corrigido" só quando a ferramenta que achou
  rodou com sucesso; achado novo de ferramenta que não rodou antes é sinalizado. Recusa
  auditoria de outro projeto.
- **Casamento de achados** (`scripts/matching.py`): pelo fingerprint e, sem ele, por ferramenta +
  regra + arquivo, sem a linha (corrigir o código desloca as linhas). Na triagem, a chave sem
  linha só vale quando não há ambiguidade: na dúvida, o achado volta a aparecer.
- Reteste e triagem são validados antes de executar qualquer ferramenta (e antes de gastar
  aprovações explícitas); erro sai com código 2.

### Alterado
- Relatório executivo: nível de risco e áreas só com problemas em aberto; linhas de triagem,
  decisões vencidas e reteste.
- Relatório técnico: seção "Achados triados", linha de triagem em cada achado, "Reteste em
  relação a" no cabeçalho.
- `slug()` passou para `scripts/common.py`.

### Corrigido
- Duas auditorias do mesmo projeto no mesmo segundo usavam a mesma pasta, e a segunda lia a
  saída bruta da primeira (uma ferramenta que falhou parecia ter rodado). A pasta agora ganha
  sufixo (`-2`, `-3`...).

## [0.7.0] - 2026-12-24 — Fase 7a: Relatórios (correlação, executivo, remediação)

### Adicionado
- **Correlação** (`scripts/correlate.py`): apontamentos de código e segredos no mesmo arquivo e
  linha, com a mesma categoria ou um CWE em comum, viram um problema só (ex.: 3 regras do
  Semgrep + 1 do Bandit sobre o mesmo `shell=True`). O achado principal é o mais grave (segredo
  ganha no empate) e o CWE dele vem primeiro. Outras áreas não são agrupadas pela linha (já têm
  unificação própria, e o Checkov aponta o recurso inteiro). Grava `correlation` no `findings.json`.
- **Plano de remediação** (`scripts/remediation.py`, `remediation-plan.md`): ações P1 a P4.
  Dependências: uma ação por pacote/versão/manifesto, com a maior versão corrigida e aviso quando
  alguma CVE não tem correção. Código e segredos: uma ação por grupo. Cloud: uma por verificação
  do Prowler. Demais áreas: uma por título. Quando a ferramenta só diz "revise o trecho", usa a
  correção-padrão do tipo de falha. Grava `remediation` no `findings.json`.
- **Relatório executivo** (`executive.md`): nível de risco (🔴 🟠 🟡 🟢), problemas por área,
  os 5 principais riscos com "o que pode acontecer" em linguagem simples, as 5 primeiras ações,
  o que não foi verificado e aviso de resultado incompleto quando alguma ferramenta não rodou.
- `config/explanations.yaml`: nomes das áreas, explicações por CWE/categoria e correções-padrão.
- Campo opcional `package` (ecossistema, nome, versão e versão corrigida) nos achados de dependências.

### Alterado
- Relatório técnico: achados agrupados ("Também apontado por"), resumo com problemas e apontamentos.
- `generate_report.py` gera os três relatórios; `-o` passa a ser a pasta de saída.
- Semgrep: `metadata.impact` é um nível (LOW/MEDIUM/HIGH), então o impacto passa a ser a mensagem da regra.
- README atualizado (versão, cloud, scripts).

## [0.6.1] - 2026-12-24 — Semgrep pelo Docker

### Alterado
- **Semgrep CE** 1.189.0 passa a rodar pela imagem Docker oficial (`semgrep/semgrep:1.189.0`),
  também no Windows (antes exigia o WSL2), por `scripts/semgrep_scan.py`:
  - as regras do registro (ex.: `p/default`, 1.074 regras) são baixadas antes pelo Python, numa
    pasta temporária; o pedido leva só o nome do conjunto, nada do projeto;
  - o scan roda num container **sem rede**, com o projeto e as regras só leitura, sem métricas,
    sem checagem de versão, sem login e sem o motor pago (Semgrep Pro); container apagado no fim;
  - nome do conjunto validado (`p/...` ou `r/...`); arquivo ou pasta local continuam aceitos;
  - a saída leva `athos_rules` (conjunto, SHA-256 e quantidade de regras) para a auditoria ser
    reproduzível; o prefixo `athos_rules.` que o Semgrep põe no ID da regra é removido.
- Adaptador do Semgrep: `sanitize_raw` (tira `extra.lines`, `extra.fix`, `metavars` e tempos, que
  podem copiar trechos do código) e `tool_version` (versão lida da saída, não "via Docker").
- `check_tools.py` deixa de sugerir o WSL2 para o Semgrep.
- O teste real do Semgrep (antes sempre pulado no Windows) roda quando a imagem existe.

## [0.6.0] - 2026-12-23 — Fase 5b: Cloud real (AWS) com Prowler

### Adicionado
- Operação `cloud_audit` (aprovação explícita de uso único) com o **Prowler** 5.55.0 pela imagem
  Docker oficial (`scripts/prowler_scan.py`): pasta `~/.aws` montada só leitura, perfil passado pelo
  nome, só as regiões e os serviços aprovados, container apagado no fim. Nunca usa `--fixer`,
  `--push-to-cloud` nem a plataforma paga (Prowler Cloud/App).
- **Aprovação explícita com alvo conta cloud** (`check_explicit_cloud`): entrada em
  `explicit_approvals` com `provider: aws`, `profile`, `account_id`, `regions` e `services`. Antes
  do scan o engine confere, com `aws sts get-caller-identity --query Account`, que o perfil aponta
  para a conta aprovada; se for outra, para (a aprovação não é gasta). `run_audit.py run --cloud-profile`.
  `policies.yaml` ganha `target: cloud`.
- Adaptador `modules/cloud_security/prowler_adapter.py` (saída OCSF): só FAIL vira achado, com a
  mensagem do Prowler como título e o ARN em `location.endpoint`. Saída bruta limpa: contagem
  PASS/FAIL/MANUAL total e por serviço, IDs que passaram e só as falhas (sem a configuração dos recursos).
- Relatório: linha "Conta cloud auditada" e limitações com as regiões e serviços verificados.
- Fixture com a saída real da conta de laboratório (número da conta trocado por `123456789012`).

### Alterado
- A limitação "nenhuma conta de cloud auditada" só aparece quando o `cloud_audit` não rodou.
- `config/tools.yaml`: Prowler via Docker (`implemented: true`); no Windows o `pip install prowler`
  falha por nomes de arquivo acima de 260 caracteres.

## [0.5.0] - 2026-12-23 — Fase 5a: Infraestrutura como código

### Adicionado
- Operação `iac_scan` (autorização inicial, só leitura) com quatro ferramentas:
  - **Trivy config** (0.77.0, o mesmo binário do `dependency_scan`): Dockerfile, Kubernetes,
    Terraform, CloudFormation e Helm;
  - **Checkov** 3.4.16 pela imagem Docker oficial (`scripts/checkov_scan.py`): sem rede, pasta do
    projeto só leitura, sem a plataforma paga (Prisma Cloud) e sem o scanner de segredos (é do Gitleaks);
  - **Kubescape** 4.0.23 sobre os manifestos do projeto, com `--keep-local` (nada vai para a
    plataforma ARMO);
  - verificação embutida de **docker-compose** (`scripts/compose_check.py`): serviço privilegiado,
    `network_mode: host`, socket do Docker, porta de banco em todas as interfaces, senha escrita
    no arquivo (só o nome da variável vai para o relatório) e imagem sem versão fixa.
- Catálogo de equivalências (`modules/infrastructure_security/iac.py`): ~40 verificações do Athos
  com título em português e severidade própria, ligando as regras iguais das três ferramentas
  (ex.: container privilegiado = CKV_K8S_16 / KSV-0017 / C-0057). A mesma falha vira um achado só.
- Limpeza das saídas brutas: sem linhas de código (Trivy), sem o conteúdo dos recursos (Checkov) e
  sem manifestos e valores de evidência (Kubescape).
- Laboratório `tests/fixtures/projects/vulnerable_infra` e fixtures com saídas reais das três ferramentas.

### Alterado
- Limitações do relatório: aviso quando há arquivos de infraestrutura e o `iac_scan` não rodou;
  a limitação fixa agora fala só de cloud e cluster reais.
- `config/severity.yaml`: Checkov (padrão Low, pois a versão gratuita não informa severidade) e Kubescape.

## [0.4.0] - 2026-12-23 — Fase 4: Mobile

### Adicionado
- Verificação embutida de manifestos mobile (`scripts/mobile_check.py`, operação `sast`):
  Android (`debuggable`, `allowBackup`, `usesCleartextTraffic`, componentes exportados sem
  permissão, `minSdk`, Network Security Config com HTTP ou certificados do usuário) e iOS
  (`Info.plist`: App Transport Security). Python puro, sem instalar nada.
- Adaptador **MobSF** 4.7.2 (`scripts/mobsf_scan.py`), operação `mobile_reversing`: análise
  estática de APK/IPA em container Docker **sem rede** (`--network none`), API chamada por dentro
  do container com chave aleatória, container removido no fim. Aproveita manifesto, rede/ATS,
  certificado, regras de código, proteções de binários, segredos (só nomes) e permissões perigosas.
- **Aprovação explícita com alvo arquivo**: entrada em `explicit_approvals` com `target_file` e
  `sha256`; arquivo alterado depois da aprovação é bloqueado. `run_audit.py run --target-file`;
  o `plan` lista os pacotes APK/IPA do projeto com o SHA-256. `policies.yaml` ganha `target: url|file`.
- Verificação embutida e MobSF unificam a mesma falha (fingerprint por app + verificação).
- Achados mobile com o controle do **OWASP MASVS v2** no campo `owasp` (o MobSF usa IDs do v1,
  convertidos); nova referência `references/owasp_masvs.md`.
- `check_tools`: ferramentas via Docker checam se a imagem existe (`docker_image`); instalação do
  MobSF por `install_tools.py` (`docker pull`).
- JADX e Apktool catalogados para uso manual (sem adaptador).
- Contrato de adaptadores: `TARGET_KIND = "file"`, `timeout(settings)` e `tool_version(raw)` opcionais.
- Laboratório mobile: app Android e `Info.plist` propositalmente vulneráveis e
  `tests/fixtures/build_lab_apk.py` (compila o APK com o Android SDK local, sem Gradle);
  fixtures com saídas reais do MobSF (já limpas).
- Relatório mostra o pacote mobile analisado.

### Alterado
- Limitações do relatório: "nenhum teste dinâmico" só depende de DAST/API; projetos Android/iOS
  sem análise de pacote avisam que o APK/IPA não foi analisado.
- Ferramentas sem adaptador aparecem como "sem adaptador" (antes "fase futura").

## [0.3.0] - 2026-12-23 — Fase 3: Web e APIs

### Adicionado
- **Aprovação explícita de uso único** para `dast` e `api_testing` (`explicit_approvals` no
  arquivo de autorização): operação, URL, responsável e validade; o engine grava `used_at` e
  recusa reutilizar. Alvo fora de localhost/rede privada exige `allow_external: true`;
  `api_testing` não roda em produção. Operações explícitas nunca rodam por padrão.
- `run_audit.py run --target-url`; o `plan` mostra as operações de aprovação explícita.
- Verificação embutida de cabeçalhos HTTP (`scripts/http_check.py`): HSTS, CSP, clickjacking,
  X-Content-Type-Options, Referrer-Policy, versão do servidor, X-Powered-By e flags de cookies
  (sem gravar valores de cookies).
- Adaptador **OWASP ZAP** passivo (Automation Framework: spider só com GET, sem enviar
  formulários, análise passiva, sem scan ativo). No Windows chama o `.jar` direto.
- Adaptador **Schemathesis** (OpenAPI): só GET/HEAD por padrão; escrita só com
  `allow_write_methods: true`.
- ZAP e verificação de cabeçalhos unificam a mesma falha (fingerprint por origem + verificação).
- Laboratório local para testes (`tests/fixtures/lab_server.py`) e fixtures com saídas reais de
  ZAP 2.17.1 e Schemathesis 4.36.5.
- `check_tools`: ferramentas embutidas, pastas de instalação conhecidas (`search_paths`) e versão
  pelo nome do arquivo (`version_file`).
- Referência `references/owasp_api_top10.md`; relatório mostra a URL testada; SARIF aponta a URL
  ou a operação da API.

### Alterado
- Limitações do relatório distinguem auditorias com e sem teste dinâmico.

### Corrigido
- SARIF falhava quando o alvo era um caminho relativo.
- Schemathesis roda com cache desligado (não deixa `.schemathesis/` com dados das requisições na pasta atual).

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
