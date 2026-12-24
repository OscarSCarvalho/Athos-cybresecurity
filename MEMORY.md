# MEMORY.md — Diário e estado do projeto Athos

> **Leia este arquivo antes de começar qualquer sessão de trabalho**, e atualize-o ao final
> (seções "Onde paramos", "Próximos passos" e "Diário"). O plano completo original está em
> [`docs/PLANO_OFICIAL.md`](docs/PLANO_OFICIAL.md).

## Resumo do projeto

Athos Cybersecurity Engine: uma Skill do Claude Code (`/athos-security-audit`) para auditoria
de segurança de software. O Claude planeja, coordena e interpreta. Ferramentas gratuitas e open
source fazem as verificações. Execução no **modo Guided**: nada sensível roda sem autorização
humana registrada.

- Responsável: Oscar (Senhor Oscar). Iniciante em cibersegurança: **explicar sempre** em linguagem
  simples o que cada ferramenta/achado significa. O projeto é um experimento: **só ferramentas
  gratuitas e open source**, sem cadastro, chave de API ou plataforma paga.
- Repositório: https://github.com/OscarSCarvalho/Athos-cybresecurity
- Branch principal: `main`
- Ambiente: Windows + WSL2/Docker. Python, YAML, JSON/SARIF, Pytest.
- Preferências: tudo em português, soluções simples, entregas pequenas e testadas.

## Onde paramos

**2026-12-24: versão 1.0.0 lançada (aprovação do Oscar).** Fase 8 concluída: 8a (Juice Shop,
`docs/VALIDACAO.md`, PR #15) e 8b (autoauditoria, `tests/security/`, `docs/SEGURANCA.md`,
`docs/CRITERIOS_V1.md`, `docs/LIMITACOES.md`, PR #16, commit `32c13fb`). Versão 1.0.0 no PR #17
(commit `7a28fbb`), com a tag `v1.0.0` e o release publicados no GitHub:
https://github.com/OscarSCarvalho/Athos-cybresecurity/releases/tag/v1.0.0

**Fase 5b (cloud real com Prowler) concluída em 2026-12-23, versão 0.6.0.** Merge do PR #10
(branch `fase-5b-cloud`) na `main` feito pelo Oscar em 2026-12-23 (commit `9a1e7a7`).
Primeiro scan real feito na conta AWS de laboratório (perfil `athos-prowler`, us-east-1, serviços
iam, s3, cloudtrail, ec2): 21 achados, todos de IAM. O número da conta fica só fora do git.

- [x] Branch padrão trocada para `main`.
- [ ] Oscar: revisar as decisões da Fase 1 listadas abaixo e dizer se quer mudar alguma.
- [x] Branch `fase-2-sca` enviada e PR #2 com merge na `main`.
- [x] Branch `fase-3-web-api` enviada e PR #4 com merge na `main`.
- [x] Branch `fase-4-mobile` enviada e PR #6 com merge na `main`.
- [x] Branch `fase-5a-iac` enviada e PR #8 com merge na `main`.
- [x] Branch `fase-5b-cloud` enviada e PR #10 com merge na `main`.
- [x] Branch `semgrep-docker` enviada e PR #12 com merge na `main` (2026-12-24).
- [x] Branch `fase-7a-relatorios` enviada e PR #13 com merge na `main` (2026-12-24).
- [x] Branch `fase-7b-triagem-reteste` enviada e PR #14 com merge na `main` (2026-12-24).
- [x] Branch `fase-8a-juice-shop` enviada e PR #15 com merge na `main` (2026-12-24).
- [x] Branch `fase-8b-autoauditoria` enviada e PR #16 com merge na `main` (2026-12-24).
- [x] Oscar aprovou o lançamento da v1.0.0 (2026-12-24).
- [x] PR #17 (versão 1.0.0) com merge; tag `v1.0.0` e release publicados (2026-12-24).
- [x] Teste contra o OWASP Juice Shop feito na Fase 8a (2026-12-24).

## Status por fase

| Fase | Status | Entrega |
| --- | --- | --- |
| 1. Fundação | ✅ Concluída (2026-12-20) | Skill inicial + Gitleaks e Semgrep ponta a ponta |
| 2. Ferramentas e execução | ✅ Concluída (2026-12-23, PR #2) | SCA (OSV-Scanner/Trivy), instalador, Bandit, SARIF |
| 3. Web e APIs | ✅ Concluída (2026-12-23, PR #4) | Aprovação explícita de uso único, cabeçalhos HTTP, ZAP passivo, Schemathesis |
| 4. Mobile | ✅ Concluída (2026-12-23, PR #6) | Manifestos (embutida), MobSF estático sem rede, aprovação por arquivo, MASVS |
| 5a. Infra como código | ✅ Concluída (2026-12-23, PR #8) | Trivy config, Checkov (Docker), Kubescape, docker-compose (embutida) |
| 5b. Cloud real | ✅ Concluída (2026-12-23, PR #10) | Prowler 5.55.0 (Docker), `cloud_audit` explícita por conta, conferência da conta antes do scan |
| 6. Produção e Runtime | ⬜ Não iniciada | Wazuh, Falco (sugestão: deixar fora da v1.0) |
| 7a. Relatórios | ✅ Concluída (2026-12-24, PR #13) | Correlação, relatório executivo, plano de remediação |
| 7b. Triagem e reteste | ✅ Concluída (2026-12-24, PR #14) | Triagem (falso positivo/confirmado/risco aceito), reteste com `--baseline` |
| 8a. Validação (Juice Shop) | ✅ Concluída (2026-12-24, PR #15) | `docs/VALIDACAO.md`, gabarito, 5 correções |
| 8b. Autoauditoria e v1.0 | ✅ Concluída (2026-12-24, PR #16) | `docs/SEGURANCA.md`, `tests/security/` (42), `docs/CRITERIOS_V1.md`, `docs/LIMITACOES.md` |

## O que existe hoje (Fases 1 a 5b)

| Item | Onde |
| --- | --- |
| Instruções da Skill (modo Guided) | `SKILL.md` |
| Configurações | `config/settings.yaml`, `tools.yaml`, `severity.yaml`, `policies.yaml`, `authorization.yaml` |
| Formato único de resultados | `schemas/finding.schema.json`, `audit.schema.json`, `tool-result.schema.json` |
| Inventário tecnológico | `scripts/detect_stack.py` |
| Verificação de ferramentas | `scripts/check_tools.py` |
| Instalação guiada | `scripts/install_tools.py` (plano por padrão; `--tools X --yes` instala) |
| Orquestração (`plan` e `run`) | `scripts/run_audit.py` (`--operations dast,api_testing --target-url URL` para testes dinâmicos; `--operations mobile_reversing --target-file app.apk` para o MobSF; `--operations cloud_audit --cloud-profile PERFIL` para o Prowler) |
| Aprovação explícita de uso único | `scripts/authorization.py` (`check_explicit` p/ URL, `check_explicit_file` p/ arquivo + SHA-256, `check_explicit_cloud` p/ conta cloud + conferência `aws_account_id`, `mark_explicit_used`) + `explicit_approvals` no arquivo do projeto |
| Prowler em Docker (conta AWS, só leitura) | `scripts/prowler_scan.py` (`~/.aws` montada só leitura, perfil pelo nome, sem `--fixer`) |
| Verificação de manifestos mobile (embutida) | `scripts/mobile_check.py` (AndroidManifest, Network Security Config, build.gradle, Info.plist) |
| MobSF em Docker sem rede | `scripts/mobsf_scan.py` (`--network none`, API chamada por dentro do container) |
| Checkov em Docker sem rede | `scripts/checkov_scan.py` (projeto montado só leitura, sem scanner de segredos) |
| Semgrep em Docker sem rede | `scripts/semgrep_scan.py` (regras do registro baixadas antes pelo Python; container sem rede, projeto e regras só leitura) |
| Verificação de docker-compose (embutida) | `scripts/compose_check.py` |
| Catálogo de equivalências de IaC | `modules/infrastructure_security/iac.py` (43 verificações; Checkov/Trivy/Kubescape) |
| Verificação de cabeçalhos HTTP (embutida) | `scripts/http_check.py` |
| Normalização e relatórios | `scripts/normalize_results.py`, `scripts/generate_report.py` (técnico, executivo e remediação), `scripts/export_sarif.py`, `templates/technical_report.md`, `executive_report.md`, `remediation_plan.md` |
| Correlação (código e segredos na mesma linha) | `scripts/correlate.py` → `correlation` no `findings.json` |
| Plano de remediação (ações P1-P4) | `scripts/remediation.py` → `remediation` no `findings.json` |
| Triagem (decisões do responsável) | `scripts/triage.py` (`list`/`add`/`apply`) → `reports/triage/<projeto>.yaml` (fora do git) |
| Reteste | `scripts/retest.py` + `run_audit.py run --baseline <auditoria anterior>` → `retest.md` |
| Gabarito de laboratório (`vuln-code-snippet`) | `scripts/validate_lab.py` |
| Resultado da validação no Juice Shop | `docs/VALIDACAO.md` |
| Segurança do próprio Athos (autoauditoria + revisão) | `docs/SEGURANCA.md` |
| Testes de "burlar o modo Guided" e arquivos hostis | `tests/security/` |
| Critérios da v1.0 com evidências / limitações | `docs/CRITERIOS_V1.md`, `docs/LIMITACOES.md` |
| Casamento de achados entre auditorias | `scripts/matching.py` (fingerprint; senão ferramenta + regra + arquivo, sem a linha) |
| Explicações em linguagem simples | `config/explanations.yaml` (áreas, "o que pode acontecer" por CWE/categoria, correções-padrão) |
| Adaptadores | `modules/secrets/gitleaks_adapter.py`, `modules/code_security/semgrep_adapter.py` e `bandit_adapter.py`, `modules/dependency_security/osv_scanner_adapter.py` e `trivy_adapter.py`, `modules/web_security/http_headers_adapter.py` e `zap_adapter.py`, `modules/api_security/schemathesis_adapter.py`, `modules/mobile_security/mobile_config_adapter.py` e `mobsf_adapter.py`, `modules/infrastructure_security/trivy_config_adapter.py`, `checkov_adapter.py`, `kubescape_adapter.py` e `compose_config_adapter.py`, `modules/cloud_security/prowler_adapter.py` |
| Referências | `references/owasp_top10.md`, `owasp_api_top10.md`, `owasp_masvs.md`, `cwe_catalog.md`, `cvss_guide.md` |
| Laboratório local para testes web | `tests/fixtures/lab_server.py` (127.0.0.1, porta livre) |
| Laboratório de IaC | `tests/fixtures/projects/vulnerable_infra` (Dockerfile, compose, Terraform AWS, Kubernetes) |
| Laboratório mobile | `tests/fixtures/projects/vulnerable_android_app`, `vulnerable_ios_app` e `tests/fixtures/build_lab_apk.py` (compila o APK com o SDK local, sem Gradle) |
| Testes (375) | `tests/` — rodar com `python -m pytest` |

Fluxo: `run_audit.py plan <pasta>` (automático) → aprovação do usuário → autorização gravada em
`reports/authorizations/<projeto>.yaml` → `run_audit.py run <pasta> --authorization ...` →
`reports/<auditoria>/` com `report.md`, `findings.json`, `findings.sarif`, `raw/` e `audit-log.jsonl`.

## Decisões tomadas

| Data | Decisão | Motivo |
| --- | --- | --- |
| 2026-12-20 | Claude é o cérebro; ferramentas fazem os scans | Resultados confiáveis e auditáveis |
| 2026-12-20 | Fase 1 enxuta: só Gitleaks + Semgrep de ponta a ponta | Validar a arquitetura antes de expandir |
| 2026-12-20 | Pastas de módulos só quando o módulo for implementado | Evitar pastas vazias |
| 2026-12-20 | Licença MIT | Padrão simples (pode mudar) |
| 2026-12-20 | Semgrep usa `p/default` (precisa internet); testes usam regras locais | Rodar testes offline |
| 2026-12-20 | Gitleaks sempre com `--redact=100`; segredos nunca copiados para resultados | Regra inviolável |
| 2026-12-20 | Operações `explicit`/`specific` nunca rodam pelo `run_audit.py` (revisto em 2026-12-23: `explicit` roda com aprovação de uso único; `specific` continua bloqueada) | Modo Guided |
| 2026-12-20 | Prowler = operação `cloud_audit` com aprovação explícita | Acessa contas reais |
| 2026-12-20 | Autorização por projeto em `reports/authorizations/` (fora do git) | Não versionar dados de auditoria |
| 2026-12-20 | Sugestão: Wazuh, Falco, Suricata e Zeek fora da v1.0 | São monitoramento contínuo, não auditoria |
| 2026-12-20 | Testar cedo com app vulnerável (ex.: OWASP Juice Shop) | Não esperar a Fase 8 |
| 2026-12-23 | Juice Shop adiado para depois da Fase 2 | Decisão do Oscar |
| 2026-12-23 | OSV-Scanner e Trivy rodam juntos; mesma CVE no mesmo pacote/manifesto = 1 achado | Fontes diferentes se complementam sem duplicar |
| 2026-12-23 | Trivy só faz dependências (`fs --scanners vuln`) na Fase 2 | Containers/IaC são escopo da Fase 5 |
| 2026-12-23 | SCA é acionado por manifesto/lockfile (`dependency_manifest`), não por linguagem | Sem manifesto não há o que analisar |
| 2026-12-23 | CVSS do OSV só é preenchido quando a versão da nota é inequívoca | Não inventar dado; a nota vai para a evidência |
| 2026-12-23 | Instalador: plano por padrão; instala só com `--yes` + `--tools` nomeadas | Modo Guided; instalar muda a máquina |
| 2026-12-23 | Instalar uma ferramenta não autoriza executá-la | Prowler/ZAP seguem com aprovação explícita |
| 2026-12-23 | Operação pertinente não autorizada continua bloqueando a auditoria inteira (sugere `--operations`) | Manter o comportamento estrito da Fase 1 |
| 2026-12-23 | Fixtures de SCA são saídas reais encurtadas; manifestos vulneráveis só em pastas temporárias nos testes | Evitar alertas do Dependabot no repositório |
| 2026-12-23 | Aprovação explícita = entrada em `explicit_approvals` com URL e validade, uso único (`used_at`) | "Aprovação a cada execução" do plano oficial |
| 2026-12-23 | Operações explícitas nunca rodam por padrão; só com `--operations` e `--target-url` | Evitar teste dinâmico acidental |
| 2026-12-23 | Alvo fora de localhost/rede privada exige `allow_external: true`; nomes de host contam como externos | Na dúvida, tratar como sistema real |
| 2026-12-23 | `api_testing` não roda em ambiente `producao` | Gera muitas requisições |
| 2026-12-23 | ZAP só passivo: spider sem enviar formulários (`postForm`/`processForm: false`), sem scan ativo | O spider padrão do ZAP enviou POST no laboratório |
| 2026-12-23 | Schemathesis só GET/HEAD por padrão, sem fase "coverage" | A fase coverage envia métodos não declarados (TRACE) |
| 2026-12-23 | Schemathesis com cache desligado (`schemathesis.toml` gerado ao lado da saída bruta) | O cache `.schemathesis/` guardava dados das requisições na pasta atual |
| 2026-12-23 | Verificação de cabeçalhos é embutida (Python puro) e entra em `dast` junto com o ZAP | Funciona sem instalar nada; ZAP e ela não duplicam achados |
| 2026-12-23 | Scan ativo, testes autenticados e TLS (testssl) ficam para depois | Exigem aprovação `specific`/credenciais |
| 2026-12-23 | Fase 4: verificação de manifestos embutida entra em `sast` (aprovação inicial) | Só lê o código-fonte do próprio projeto |
| 2026-12-23 | MobSF = `mobile_reversing` (explícita) com alvo arquivo: `target_file` + `sha256`, uso único | Arquivo trocado depois da aprovação é bloqueado |
| 2026-12-23 | MobSF roda com `--network none`; API chamada via `docker exec`, chave aleatória por execução | Nada do app sai da máquina (o MobSF consultaria Play Store/App Store) e nenhuma porta fica aberta |
| 2026-12-23 | MobSF só estático; dinâmico (emulador/Frida) fica para depois | Exige ambiente controlado |
| 2026-12-23 | JADX e Apktool só catalogados (sem adaptador) | Decisão do Oscar; o MobSF já os usa por dentro |
| 2026-12-23 | Severidade das falhas de manifesto vem do catálogo Athos, mesmo quando o MobSF acha | Embutida e MobSF unificam por (app, verificação) sem divergir |
| 2026-12-23 | `minSdk` < 29 vira achado Low (configurável em `mobile.min_sdk_recommended`) | Mesmo limite do MobSF, mas sem tratar como falha grave |
| 2026-12-23 | Saída bruta do MobSF guarda só seções de análise; segredos só com o nome | Strings, URLs, logs e Info.plist podem conter dados do app |
| 2026-12-23 | APK de laboratório compilado na hora (não versionado) | Evitar binários no repositório |
| 2026-12-23 | Fase 5 dividida: 5a (IaC, arquivos) agora; 5b (Prowler, cloud real) depois | Decisão do Oscar; 5b precisa de conta de teste |
| 2026-12-23 | Só ferramentas gratuitas; partes pagas (Prisma Cloud, ARMO) nunca usadas | Pedido do Oscar: projeto é experimento |
| 2026-12-23 | Checkov pela imagem Docker oficial, sem rede e com o projeto só leitura | Evita conflitos do pip e garante que nada sai da máquina |
| 2026-12-23 | Checkov com `--skip-framework secrets` | Segredos são do Gitleaks; o scanner do Checkov copiaria contexto |
| 2026-12-23 | Catálogo de equivalências de IaC com severidade do Athos; fora do catálogo: Trivy/Kubescape mantêm a sua, Checkov = Low | O Checkov gratuito não informa severidade; evita 3 achados para a mesma falha |
| 2026-12-23 | Ordem das ferramentas de IaC: Trivy config, Checkov, Kubescape, compose | No dedupe fica a 1ª; o Trivy dá a linha exata |
| 2026-12-23 | Verificação embutida de docker-compose | Checkov e Trivy não analisam compose (banco exposto, privileged, senha no arquivo) |
| 2026-12-23 | Kubernetes: fingerprint por arquivo (não por workload) | As ferramentas nomeiam o recurso de jeitos diferentes; vários workloads no mesmo arquivo juntam a mesma falha |
| 2026-12-23 | Análise de imagens Docker prontas (trivy image) fica para depois | Precisa decidir como aprovar qual imagem analisar |
| 2026-12-23 | Fase 5b só AWS; conta de laboratório vazia, usuário IAM só com SecurityAudit + ViewOnlyAccess | Somente leitura garantido pela própria AWS |
| 2026-12-23 | Prowler pela imagem Docker oficial (`prowlercloud/prowler:5.55.0`), não pelo pip | No Windows o pip falha: arquivos do Prowler e do msgraph passam do limite de 260 caracteres; ligar caminhos longos exigiria administrador |
| 2026-12-23 | `cloud_audit` com alvo `cloud`: aprovação com provider, profile, account_id, regions e services, uso único | "Aprovação a cada execução" e escopo pequeno e explícito |
| 2026-12-23 | Antes do scan o engine confere a conta do perfil (`aws sts get-caller-identity --query Account`); outra conta = parado, aprovação não é gasta | Pedido do Oscar: se for outra conta, pare |
| 2026-12-23 | Credenciais: o Athos nunca lê `~/.aws/credentials`; a pasta `~/.aws` vai ao container só leitura e o perfil é passado pelo nome | Nenhuma chave em logs, relatórios, testes ou commits |
| 2026-12-23 | Número da conta só em `reports/` (fora do git); fixtures usam `123456789012` | Pedido do Oscar |
| 2026-12-23 | Regiões e serviços validados (só letras minúsculas, números e hífen) | Um valor da aprovação nunca vira opção do Prowler (ex.: `--fixer`) |
| 2026-12-23 | Título do achado de cloud = mensagem do Prowler (o problema), não o título da verificação (o estado desejado) | O título do Prowler soava como o contrário do problema |
| 2026-12-23 | Saída bruta do Prowler guarda contagem PASS/FAIL/MANUAL total e por serviço, IDs que passaram e só as falhas (sem `resources[].data`) | A configuração completa dos recursos pode ter dados sensíveis |
| 2026-12-24 | Semgrep pela imagem Docker oficial, versão fixa (`semgrep/semgrep:1.189.0`) | No Windows o Semgrep não roda direto; o Docker já é usado por Checkov/MobSF/Prowler |
| 2026-12-24 | Regras do registro baixadas pelo Python antes; o container do scan roda sem rede | O código do projeto nunca fica num container com rede |
| 2026-12-24 | Saída bruta do Semgrep sem `lines`, `fix`, `metavars` e tempos; leva `athos_rules` (SHA-256 e nº de regras) | Trechos de código podem ter segredos; auditoria reproduzível |
| 2026-12-24 | Fase 7 dividida: 7a (correlação, executivo, remediação) e 7b (triagem + reteste) | Decisão do Oscar |
| 2026-12-24 | Correlação só para código e segredos: mesmo arquivo + linha + (mesma categoria ou CWE em comum) | Outras áreas já unificam nos adaptadores; o Checkov aponta o recurso inteiro e juntaria problemas diferentes |
| 2026-12-24 | Achados originais ficam intactos (findings.json e SARIF); o grupo só aponta para eles | Nada se perde; a correlação é uma visão |
| 2026-12-24 | Duas ferramentas concordando = "maior confiança", mas continua *detectado* | Confirmar exige olhar a evidência (plano oficial) |
| 2026-12-24 | Prioridade: P1 = Critical ou segredo exposto; P2 = High; P3 = Medium; P4 = Low/Info | Simples; credencial exposta pede ação imediata |
| 2026-12-24 | Correção-padrão por CWE quando a ferramenta só diz "revise o trecho" | O Oscar é iniciante: o plano precisa dizer o que fazer |
| 2026-12-24 | Relatórios em HTML ficam para depois | Markdown já abre bem no VS Code e no GitHub |
| 2026-12-24 | Triagem em `reports/triage/<projeto>.yaml` (fora do git); motivo, nome e data obrigatórios; o Claude só sugere | Modo Guided: quem decide é o responsável |
| 2026-12-24 | Novo status `Accepted Risk`; falso positivo e risco aceito saem da contagem e do plano, mas ficam no relatório técnico | Auditoria rastreável; nada some sem registro |
| 2026-12-24 | Decisão sobre um achado vale para o grupo da correlação inteiro | O Oscar decide por problema, não por apontamento |
| 2026-12-24 | Casamento: fingerprint; senão ferramenta + regra + arquivo sem a linha; na triagem só sem ambiguidade | Corrigir o código desloca linhas; na dúvida o achado volta a aparecer (falha segura) |
| 2026-12-24 | Reteste: "corrigido" só se a ferramenta que achou rodou com sucesso; senão "não verificado" | Ausência por falha/escopo não prova correção |
| 2026-12-24 | Reteste e triagem validados antes de executar qualquer ferramenta e de gastar aprovações | Erro de arquivo não pode consumir aprovação explícita |
| 2026-12-24 | Juice Shop v20.5.0: código fora do repositório (`C:\Projetos\athos_lab`), app só em 127.0.0.1, desligada no fim | Vulnerável de propósito |
| 2026-12-24 | Código de saída fora de `OK_EXIT_CODES` é falha mesmo com arquivo gravado | OSV sem rede gravava resultado vazio e parecia "0 achados" |
| 2026-12-24 | Achados em arquivos de teste ganham `context: test` (vão para o fim, não somem) | 63 dos 74 segredos do Juice Shop estavam em `test/`; segredo real pode vazar em teste |
| 2026-12-24 | Semgrep continua com `p/default` | Regras extras: 2x ruído e 3x tempo para +1 trecho |
| 2026-12-24 | `api_testing` no Juice Shop não rodou (só há POST) | Liberar escrita é decisão do Oscar |
| 2026-12-24 | Autoauditoria numa cópia limpa (`git archive`), sem `reports/` | `reports/` tem auditorias e autorizações (número da conta AWS) fora do git |
| 2026-12-24 | XML do projeto auditado com `<!ENTITY` é recusado | A "bomba de entidades" era expandida pelo Python atual |
| 2026-12-24 | Adaptadores só de `modules.` | Configuração não pode carregar módulo qualquer |
| 2026-12-24 | Suíte de segurança conferida por sabotagem | Teste de segurança que só passa não prova nada |
| 2026-12-24 | Lançar a v1.0.0 (mesmo código da 0.10.0) | Decisão do Oscar: 17 critérios cumpridos, 3 parciais, limitações documentadas |

## Próximos passos

1. Depois da v1.0 (opcionais, cada um com plano aprovado pelo Oscar): ZAP AJAX spider para SPAs; `semgrep.config` com lista (ex.:
   p/default + p/nodejsscan); relatórios em HTML; travar versões em `requirements.txt`.
2. Fase 5b, opcional: um segundo scan (nova aprovação) para ver o PASS/FAIL por serviço de S3,
   CloudTrail e EC2 (o 1º scan só guardou as falhas, todas de IAM); títulos em português para as
   verificações mais comuns do Prowler; outras regiões/serviços.
3. Análise de imagens Docker prontas (`trivy image`): definir a aprovação (nome da imagem local).
4. Teste completo contra o OWASP Juice Shop (adiado; agora dá para rodar no Docker).
5. Pendências da Fase 3 para depois: scan ativo do ZAP (`specific` + laboratório), testes
   autenticados (ZAP/Schemathesis com login), testes de TLS (testssl.sh).
6. Pendências da Fase 4 para depois: análise mobile dinâmica (MobSF + emulador/Frida), teste com
   um IPA real (o laboratório usa um IPA mínimo, sem binário Mach-O).
7. Opcional: SCA offline (`osv-scanner --offline-vulnerabilities` com banco local).

## Observações técnicas

- O Semgrep ignora pastas `tests/` por padrão; os testes copiam o app vulnerável para uma
  pasta temporária.
- Semgrep 1.189.0 pela imagem `semgrep/semgrep:1.189.0` (~1,6 GB; rótulo `athos=semgrep`). O rótulo
  da imagem aponta para o repositório `semgrep-proprietary`, mas sem login o motor é o gratuito
  (`engine_kind: OSS` na saída). Sem login o Semgrep devolve `"requires login"` em `extra.lines`.
  O registro (`https://semgrep.dev/c/p/default`) responde sem login (2,5 MB, 1.074 regras; Semgrep
  Rules License v1.0, uso interno permitido). O Semgrep prefixa o ID da regra com o nome da pasta
  das regras (`athos_rules.`); o script remove. Scan do app de laboratório: ~21 s.
- O Docker cria uma pasta vazia no host quando o caminho montado não existe: conferir antes.
- O nome real do repositório é `Athos-cybresecurity` (com "cybre"); o plano original usava
  `athos-cybersecurity-engine`. Renomear é opcional.
- Na máquina do Oscar o repositório está em `C:\Projetos\athos_Cybersecurity\Athos-cybresecurity`;
  a pasta-mãe é outro repo git vazio (branch `master`) e não deve receber commits.
- Ambiente em 2026-12-23: instalados via winget Gitleaks 8.30.1, OSV-Scanner 2.8.1, Trivy 0.77.0;
  Bandit 1.9.4 via pip. Semgrep ausente. Depois da Fase 3 foram instalados WSL 3.0.5 e Docker
  Desktop 4.103.0 (backend WSL2); funcionando desde o reinício. Java no PATH: Temurin JRE 17;
  `javac` vem do JDK 22 (`C:\Program Files\Java\jdk-22`). Android SDK em
  `%LOCALAPPDATA%\Android\Sdk` (build-tools 34/35, platforms 34/36/37.2).
- MobSF 4.7.2 (imagem `opensecurity/mobile-security-framework-mobsf:latest`, ~2,6 GB). A versão
  vem no campo `version` do relatório (`v4.7.2`). Aceita a chave da API por `MOBSF_API_KEY`;
  `MOBSF_DOMAIN_MALWARE_SCAN=0` desliga a checagem de domínios. Análise do APK de laboratório
  leva ~45 s (a maior parte é o MobSF subir). As regras de código usam IDs do MASVS v1 (`MSTG-*`).
- Containers do MobSF levam o rótulo `athos=mobsf` (`docker ps -a --filter label=athos=mobsf`).
- Checkov 3.4.16 (imagem `bridgecrew/checkov:latest`, ~800 MB, licença Apache-2.0 no rótulo da imagem;
  rótulo `athos=checkov` nos containers). A versão gratuita devolve `severity: null`. Sai com JSON
  em lista quando há vários tipos (terraform, kubernetes, dockerfile) e em objeto quando há um só.
  Não analisa docker-compose. `check_result.entity` copia o recurso inteiro (senhas incluídas).
- Kubescape 4.0.23 via winget (`%LOCALAPPDATA%\Microsoft\WinGet\Packages\kubescape...`). Baixa os
  controles do GitHub a cada execução (cache em `%USERPROFILE%\.kubescape`). O caminho do arquivo
  vem em `resources[].source` relativo à raiz do repositório git (ou da pasta analisada).
- Trivy config: `CauseMetadata.Code` copia as linhas do arquivo; recursos Kubernetes não têm nome
  em `CauseMetadata.Resource` (só Terraform/CloudFormation).
- AWS CLI 2.44.7 em `%LOCALAPPDATA%\Programs\Amazon\AWSCLIV2` (fora do PATH do processo; achada pelo
  PATH do registro). Perfil `athos-prowler`, região padrão us-east-1, configurado pelo Oscar.
- Prowler 5.55.0 (imagem `prowlercloud/prowler:5.55.0`, ~780 MB, Apache-2.0; usuário 1000, entrypoint
  `prowler`). Rótulo `athos=prowler` nos containers. Saída `prowler.ocsf.json` (lista OCSF, um item por
  verificação e recurso). `--ignore-exit-code-3` evita o código 3 (= há falhas). O scan de
  laboratório (us-east-1; iam, s3, cloudtrail, ec2) levou ~77 s: 31 PASS, 21 FAIL, 1 MANUAL.
  A conta nova já vem com roles da AWS (ex.: `AccountFullAccessRole`, `AWSServiceRoleFor...`) que
  aparecem nos achados de IAM.
- No Git Bash, `docker run -v X:/src` precisa de `MSYS_NO_PATHCONV=1` (o Bash converte `/src`); pelo
  Python (subprocess) não há esse problema.
- OSV-Scanner: sai com 1 quando acha vulnerabilidades e com 128 (sem arquivo de saída) quando
  não há manifestos. Para `requirements.txt` ele resolve dependências indiretas pela internet.
- OSV normaliza versões (`5.3` vira `5.3.0`); por isso a versão não entra no fingerprint de SCA.
- ZAP 2.17.1 (winget, usa o Java 22 instalado) fica em `C:\Program Files\ZAP\Zed Attack Proxy`, fora
  do PATH. `zap.bat` só funciona com a pasta do ZAP como diretório atual; o adaptador chama
  `java -jar zap-2.17.1.jar` direto. `zap -version` leva ~15 s; a versão vem do nome do `.jar`.
  Uma execução passiva no laboratório leva ~17 s. O ZAP usa `%USERPROFILE%\ZAP` como pasta de dados.
- Schemathesis 4.36.5 (pip, Python 3.13). Sai com 1 quando acha falhas. O relatório JSON
  (`--report json`) é um resumo por código (ST101...) e operação, sem corpo das requisições.
- Na geração positiva o Schemathesis quase não gera inteiros negativos; por isso o erro proposital
  do laboratório dispara com IDs acima de 1 milhão.

## Diário

### 2026-12-20
- Oscar enviou o plano oficial completo (registrado em `docs/PLANO_OFICIAL.md`).
- Proposta aceita: começar pela Fase 1 enxuta.
- Repositório criado vazio. Fase 1 implementada: SKILL.md, configs, schemas, detect_stack,
  check_tools, run_audit, adaptadores Gitleaks e Semgrep, relatório Markdown, 66 testes.
- Teste real com Gitleaks 8.30 e Semgrep 1.190 num app vulnerável: 1 segredo e 2 injeções
  encontrados, e o valor do segredo não aparece em nenhum arquivo gerado.
- Branches: o PR 1 fechou quando a branch de trabalho foi renomeada para `master`. O código foi
  colocado na `main`, que agora é a padrão.
- Criado este MEMORY.md e o CLAUDE.md com a rotina de leitura e atualização.

### 2026-12-23
- Início: 66 testes (65 passaram, 1 pulado por falta de Gitleaks/Semgrep). Plano da Fase 2
  aprovado pelo Oscar; Juice Shop fica para depois.
- Instalados via winget (com aprovação): OSV-Scanner, Trivy e Gitleaks.
- Branch `fase-2-sca`: adaptadores OSV-Scanner, Trivy e Bandit; `install_tools.py`;
  `export_sarif.py`; detecção de manifestos no `detect_stack`; limitações dinâmicas no relatório.
- Correções achadas no caminho: autorização com YAML inválido dava traceback; projeto só com
  `requirements.txt` não acionava o SCA; saída bruta do Bandit trazia trechos de código.
- Teste real num projeto sintético (lodash 4.17.15, pyyaml 5.3, requests 2.19.1 + app.py):
  32 achados (2 Critical); Trivy repetiu 12 achados do OSV, unificados; segredo do app de
  teste ausente de todos os arquivos gerados.
- Final: 98 testes (97 passaram, 1 pulado: execução real do Semgrep).
- PR #2 aberto e com merge na `main` pelo Oscar (commit `ec14e28`); testes na `main`: 97
  passaram, 1 pulado. MEMORY.md atualizado via PR próprio (branch `memory-fase-2-merge`).
- Fase 3 aprovada pelo Oscar ("pode instalar e começar"); instalados ZAP 2.17.1 (winget) e
  Schemathesis 4.36.5 (pip).
- Branch `fase-3-web-api`: aprovação explícita de uso único, `--target-url`, verificação embutida
  de cabeçalhos, ZAP passivo, Schemathesis só leitura, laboratório local para testes.
- Achados no caminho: o spider do ZAP enviava POST (formulário de login) mesmo sem scan ativo, e a
  fase "coverage" do Schemathesis enviava TRACE; ambos desligados. SARIF falhava com alvo relativo.
- Teste real contra o laboratório: 14 achados (ZAP, cabeçalhos e Schemathesis), segunda execução
  com a mesma aprovação bloqueada, valor do cookie de sessão ausente de todos os arquivos.
- Final: 153 testes (152 passaram, 1 pulado: execução real do Semgrep).
- PR #4 aberto e com merge na `main` pelo Oscar (commit `7b30134`); testes na `main`: 152
  passaram, 1 pulado. Branch `fase-3-web-api` apagada; MEMORY.md atualizado via PR próprio.
- Fase 4 aprovada pelo Oscar ("pode baixar e começar"; JADX/Apktool só no catálogo). Docker já
  funcionava após o reinício; imagem do MobSF baixada.
- Branch `fase-4-mobile`: verificação embutida de manifestos (Android/iOS), adaptador MobSF em
  Docker sem rede, aprovação explícita por arquivo (caminho + SHA-256), MASVS v2 nos achados,
  `check_tools` confere a imagem Docker, laboratório Android/iOS e APK compilado na hora.
- Teste real: APK de laboratório -> 21 achados (3 High), as 9 falhas do código-fonte unificadas
  com as do MobSF, segunda execução bloqueada (uso único), valor do segredo falso ausente de todos
  os arquivos gerados, nenhum container sobrando. IPA mínimo -> 4 achados de ATS.
- Final: 192 testes (191 passaram, 1 pulado: execução real do Semgrep).
- PR #6 aberto e com merge na `main` pelo Oscar (commit `a3b915d`); testes na `main`: 191
  passaram, 1 pulado. MEMORY.md atualizado via PR próprio (branch `memory-fase-4-merge`).
- PR #7 (MEMORY.md da Fase 4) com merge; branches `fase-4-mobile` e `memory-fase-4-merge` apagadas
  (local e remoto) a pedido do Oscar.
- Oscar pediu explicação da Fase 5; decidiu dividir em 5a (IaC) e 5b (cloud real). Pediu: explicar
  sempre (é iniciante em cibersegurança) e só ferramentas gratuitas (é um experimento).
- Instalados com aprovação: imagem Docker do Checkov 3.4.16 e Kubescape 4.0.23 (winget).
- Branch `fase-5a-iac`: operação `iac_scan` com Trivy config, Checkov (Docker sem rede), Kubescape
  (`--keep-local`) e verificação embutida de docker-compose; catálogo de 43 verificações com
  equivalências entre ferramentas; limpeza das saídas brutas; laboratório `vulnerable_infra`.
- Achados no caminho: Checkov gratuito sem severidade; Trivy e Checkov copiavam a senha falsa na
  saída bruta (linhas de código / recurso inteiro); Kubescape guarda manifestos e caminhos locais;
  nenhuma das ferramentas analisa docker-compose.
- Teste real no laboratório: 97 apontamentos brutos -> 55 achados (8 High) + 1 do Gitleaks; senhas
  falsas ausentes de todos os arquivos gerados; nenhum container sobrando. ~17 s no total.
- Final: 211 testes (210 passaram, 1 pulado: execução real do Semgrep).
- PR #8 aberto e com merge na `main` pelo Oscar (commit `6917fa3`); testes na `main`: 210
  passaram, 1 pulado. MEMORY.md atualizado via PR próprio (branch `memory-fase-5a-merge`).
- Oscar criou a conta AWS de laboratório (Free plan) e o usuário IAM `athos-prowler` (SecurityAudit +
  ViewOnlyAccess) e configurou o perfil sozinho; AWS CLI 2.44.7 instalada via winget.
- Fase 5b aprovada pelo Oscar ("pode instalar e rodar o primeiro scan"). O pip do Prowler falhou
  no Windows (caminhos > 260 caracteres); trocado pela imagem Docker oficial, mesma versão.
- Branch `fase-5b-cloud`: adaptador Prowler, `scripts/prowler_scan.py`, aprovação explícita com
  alvo `cloud` (`check_explicit_cloud`), conferência da conta antes do scan, `--cloud-profile`,
  linha "Conta cloud auditada" no relatório, limitações de cloud por escopo.
- 1ª tentativa bloqueada pelo próprio engine (AWS CLI fora do PATH do processo) antes de qualquer
  execução, sem gastar a aprovação; corrigido com `find_binary`.
- Scan real (~77 s): 21 achados de IAM (1 Critical, 4 High, 11 Medium, 5 Low): AdministratorAccess
  anexada, usuário sem MFA e com chave de longa duração, política de senha fraca, gerenciamento
  centralizado de root desligado, role `AccountFullAccessRole` sem proteção "confused deputy",
  permissões de Bedrock/SageMaker nunca usadas. Nenhuma falha em S3, CloudTrail e EC2.
- Conferido: nenhuma chave AWS nos arquivos gerados; número da conta só em `reports/`; nenhum
  container sobrando; aprovação marcada como usada.
- Final: 234 testes (233 passaram, 1 pulado: execução real do Semgrep).
- PR #10 aberto e com merge na `main` pelo Oscar (commit `9a1e7a7`); testes na `main`: 233
  passaram, 1 pulado. MEMORY.md atualizado via PR próprio (branch `memory-fase-5b-merge`).

### 2026-12-24
- Oscar retomou o projeto e escolheu rodar o Semgrep pelo Docker antes da Fase 7.
- Docker Desktop estava desligado; ligado. Imagem `semgrep/semgrep:1.189.0` baixada (aprovada pelo
  Oscar ao escolher o item; licença LGPL-2.1, sem cadastro).
- Branch `semgrep-docker`: `scripts/semgrep_scan.py`, adaptador com `sanitize_raw`/`tool_version`,
  `tools.yaml` via Docker, dica do WSL2 removida, testes unitários novos e teste real reativado.
- Achados no caminho: o Docker criou uma pasta vazia ao montar um caminho inexistente (o script
  agora confere antes); o ID da regra vinha com o prefixo da pasta montada; a versão sairia como
  "via Docker".
- Teste real com `p/default` no app de laboratório: 28 s, 10 achados do Semgrep + 4 do Bandit,
  segredo ausente de todos os arquivos, nenhum container sobrando.
- Final: 248 testes passaram, nenhum pulado. Versão 0.6.1.
- Oscar fez o merge do PR #12; Fase 7 dividida em 7a/7b e 7a aprovada.
- Branch `fase-7a-relatorios`: `scripts/correlate.py`, `scripts/remediation.py`, relatórios
  executivo e de remediação (templates novos), relatório técnico agrupado, `config/explanations.yaml`,
  campo `package` nos achados de dependências, `correlation`/`remediation` no `findings.json`.
- Achados no caminho: o Bandit classifica `eval` como CWE-78 (a explicação dizia "comandos do
  sistema"; agora o CWE do principal vem primeiro); a recomendação do Semgrep/Bandit é genérica
  (agora há correção-padrão por CWE); o "impacto" do Semgrep era só um nível ("MEDIUM").
- Teste real (segredos + código + dependências no app de laboratório, 33 s): 16 apontamentos ->
  6 problemas (4 apontados por mais de uma ferramenta) -> 6 ações; nível de risco 🔴 por causa da
  credencial exposta; segredo ausente de todos os arquivos.
- Final: 272 testes passaram, nenhum pulado. Versão 0.7.0.
- PR #13 (7a) com merge pelo Oscar; 7b iniciada.
- Branch `fase-7b-triagem-reteste`: `scripts/matching.py`, `scripts/triage.py`, `scripts/retest.py`,
  `templates/retest_report.md`, `run --baseline/--triage`, seção de triados no relatório técnico,
  status `Accepted Risk`, `slug()` em `common.py`.
- Teste real pela linha de comando ("lojinha", cópia do app de laboratório): auditoria inicial (16
  apontamentos), 3 decisões (falso positivo, confirmado, risco aceito com validade; decisão sem
  motivo recusada), correção do SQL e do eval com as linhas deslocadas em 2, reteste: 8 corrigidos,
  8 continuam, 0 novos; as 3 decisões continuaram valendo; segredo ausente de todos os arquivos.
- Bug achado no caminho: duas auditorias do mesmo projeto no mesmo segundo usavam a mesma pasta
  e a segunda lia a saída bruta da primeira (ferramenta que falhou parecia ter rodado); agora a
  pasta ganha sufixo (-2, -3...).
- Final: 304 testes passaram, nenhum pulado. Versão 0.8.0.
- PR #14 (7b) com merge; Fase 8 dividida em 8a (Juice Shop) e 8b (autoauditoria + v1.0); 8a aprovada.
- Baixados: imagem `bkimminich/juice-shop:v20.5.0` (526 MB) e código v20.5.0 em
  `C:\Projetos\athos_lab\juice-shop-20.5.0`. Autorização em `reports/authorizations/juice-shop.yaml`.
- Auditoria do código (3 min): 475 apontamentos -> 472 problemas -> 234 ações. Gabarito
  (`validate_lab.py`): 9 de 35 trechos na linha (26%) + 1 parcial; 19 dos não detectados são falhas
  de lógica. Bibliotecas vulneráveis de propósito encontradas (jsonwebtoken, express-jwt,
  sanitize-html, marsdb, notevil, lodash).
- `dast` contra o container (36 s): 5 achados; o spider do ZAP quase não enxerga a SPA.
- Bugs do Athos achados e corrigidos: OSV 127 como sucesso (rede caiu na 1ª rodada; na 2ª achou 210),
  ruído de testes, principais riscos repetidos, texto do cloud_audit no plano, "1 deles foram".
- PR #15 (8a) com merge; 8b iniciada.
- Autoauditoria (cópia limpa, 1 min): 889 apontamentos, 860 nos laboratórios de teste, 29 no código
  do Athos analisados um a um; 0 segredos reais; dependências instaladas sem vulnerabilidades (OSV).
  Corrigidos: XML com entidade (mobile_check) e carregamento de módulo (normalize_results).
- `tests/security/`: 42 testes (burlar o Guided pela porta da frente + XML hostil); sabotagem
  (checagens desligadas) fez 16 falharem; com o código normal, todos passam.
- Docs: `docs/SEGURANCA.md`, `docs/CRITERIOS_V1.md` (17/17, 3 parciais), `docs/LIMITACOES.md`.
- Final: 375 testes passaram, nenhum pulado. Versão 0.10.0.
- Chave de acesso do IAM `athos-prowler` excluída pelo Oscar (a AWS responde InvalidClientTokenId).
- PR #16 (8b) com merge; o Oscar aprovou o lançamento da v1.0.0. Branch `release-v1.0.0` com a versão.
- PR #17 com merge (commit `7a28fbb`); conferidos versão 1.0.0 na `main` e 331 testes de unidade e
  segurança; criadas a tag anotada `v1.0.0` e o release "Athos Cybersecurity Engine 1.0.0".
