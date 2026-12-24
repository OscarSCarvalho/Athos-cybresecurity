# Validação do Athos contra o OWASP Juice Shop (Fase 8a)

Resultado do Athos (v0.9.0) contra uma aplicação **vulnerável de propósito**, de tamanho real.
O objetivo foi medir o que o Athos encontra, o que deixa passar e onde ele falha, para corrigir
o que for dele e documentar o que for limite das ferramentas.

## Laboratório

| Item | Valor |
| --- | --- |
| Alvo | OWASP Juice Shop **v20.5.0** (licença MIT), 2026-11-28 |
| Código-fonte | tarball oficial do GitHub (`sha256 438095f8…df639`), fora do repositório do Athos |
| Aplicação rodando | imagem `bkimminich/juice-shop:v20.5.0`, container ligado só em `127.0.0.1:3000`, desligado no fim |
| Data | 2026-12-24 |
| Autorização | `reports/authorizations/juice-shop.yaml` (fora do git): `secrets_scan`, `sast`, `dependency_scan`, `iac_scan` + aprovação explícita de uso único para `dast` |

Como repetir:

```bash
python scripts/run_audit.py plan <pasta-do-juice-shop>
python scripts/run_audit.py run <pasta> --authorization <auth.yaml> --operations secrets_scan,sast,dependency_scan,iac_scan
docker run -d --rm --name athos-lab-juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop:v20.5.0
python scripts/run_audit.py run <pasta> --authorization <auth.yaml> --operations dast --target-url http://127.0.0.1:3000
docker stop athos-lab-juice-shop
python scripts/validate_lab.py <pasta> reports/<auditoria-do-código>/findings.json   # gabarito
```

## Auditoria do código (3 min 16 s)

| Ferramenta | Versão | Apontamentos |
| --- | --- | --- |
| Gitleaks | 8.30.1 | 75 (63 dos 74 que sobram depois de unificar estão em arquivos de teste/exemplo) |
| Semgrep CE (`p/default`, Docker sem rede) | 1.189.0 | 69 |
| Bandit | 1.9.4 | 0 (o projeto quase não tem Python) |
| OSV-Scanner | 2.8.1 | 210 |
| Trivy (dependências) | 0.77.0 | 146 |
| Trivy config | 0.77.0 | 69 |
| Checkov (Docker sem rede) | 3.4.16 | 120 |
| Verificação de docker-compose (embutida) | — | 1 |

Depois de unificar e correlacionar: **475 apontamentos → 472 problemas → 234 ações**
(84 P1, 50 P2, 64 P3, 36 P4).

### Gabarito do código (`scripts/validate_lab.py`)

O Juice Shop marca no próprio código as linhas vulneráveis dos desafios (`vuln-code-snippet`).
São 38 trechos; 3 estão em Solidity, que nenhuma das ferramentas analisa.

| Resultado | Trechos |
| --- | --- |
| Achado na linha vulnerável (± 2 linhas) | **9 de 35 (26%)** |
| Achado só dentro do trecho (parcial) | 1 |
| Não detectado | 25 |
| Fora do alcance (Solidity) | 3 |

**Encontrados:** as injeções de SQL do login e da busca (5 desafios, Semgrep), a chave de nuvem
escondida no Terraform (Gitleaks, nas duas cópias), a exposição do diretório `/ftp` e dos logs de
acesso (Semgrep) e, parcialmente, a imagem vulnerável no docker-compose.

**Não encontrados, e por quê:**

- **19 são falhas de lógica** que ferramentas automáticas de padrão não pegam: rota de
  administração ou de "score board" acessível, perguntas de segurança fracas, regra de senha fraca,
  falhas nas passkeys, cadastro como admin, injeção de prompt no chatbot, métricas expostas,
  "segurança por obscuridade". Precisam de revisão humana ou de teste dinâmico autenticado.
- **6 seriam alcançáveis por SAST**, mas o Semgrep CE não pegou: XSS no Angular
  (`bypassSecurityTrustHtml`, 3 desafios), injeção NoSQL nas avaliações (1) e redirecionamento
  aberto (2). O Semgrep gratuito não acompanha os dados entre arquivos e funções.

**Experimento com mais regras** (só para medir, sem mudar o padrão): `p/default` +
`p/typescript`, `p/javascript`, `p/owasp-top-ten`, `p/nodejs`, `p/nodejsscan`, `p/xss` e
`p/security-audit` (todas gratuitas). O Semgrep dobrou os apontamentos (69 → 136) e levou o
triplo do tempo, para ganhar **um** trecho (injeção NoSQL das passkeys, regra do `p/nodejsscan`).
Decisão: manter `p/default`; para projetos Node, `p/nodejsscan` pode ser usado em
`config/settings.yaml` (`semgrep.config`).

### Dependências

O Athos encontrou as bibliotecas vulneráveis de propósito usadas nos desafios de "componentes
vulneráveis": `jsonwebtoken` 0.1.0 e `express-jwt` 0.1.3 (JWT forjado e sem assinatura),
`sanitize-html` 1.4.2 ("Vulnerable Library"), `marsdb` 0.6.11, `notevil` 1.3.3 e `lodash` 2.4.2,
num total de 179 apontamentos em 45 pacotes. Ficou de fora o pacote de *typosquatting*
(`ngy-cookie`): é um impostor sem aviso de segurança publicado, e nenhum scanner de CVE o pega.

## Aplicação rodando (`dast`, 36 s)

5 achados: Content-Security-Policy ausente, CORS aberto (`Access-Control-Allow-Origin: *`),
Referrer-Policy ausente, site sem HTTPS (esperado em localhost) e a classificação "aplicação web
moderna".

**Limitação encontrada:** o Juice Shop é uma SPA (Angular). O *spider* tradicional do ZAP quase
não enxerga os links montados por JavaScript, então o ZAP passivo não chegou a `/ftp`,
`/metrics` nem `/support/logs`. Para SPAs seria preciso o *AJAX spider* do ZAP (usa um
navegador), que fica como melhoria futura.

**API (`api_testing`) não rodou:** o OpenAPI do Juice Shop só tem `POST /orders`, e o Athos, por
padrão, só testa GET/HEAD. Liberar escrita (`allow_write_methods: true`) é decisão do responsável.

## Problemas do Athos encontrados e corrigidos

| Problema | Correção |
| --- | --- |
| **OSV-Scanner sem acesso ao OSV.dev** (rede instável) saiu com código 127 e gravou `{"results": []}`; o Athos registrou "sucesso, 0 achados". | Código de saída fora do esperado é sempre falha, mesmo com arquivo gravado (`OK_EXIT_CODES` de cada adaptador; ZAP: 0 e 2). A segunda rodada, com rede, achou 210. |
| 63 dos 74 "segredos" estavam em arquivos de teste (`test/`), empurrando o resto para baixo. | Achados em arquivos de teste/exemplo ganham `context: test`: continuam no relatório, mas vêm por último no plano e no executivo. |
| Os "5 principais riscos" do executivo eram o mesmo problema em 4 cópias do arquivo. | Riscos diferentes, com "+N outros locais"; dependências agrupadas por pacote. |
| O plano sugeria `cloud_audit` "com URL do alvo" só porque o projeto tem Terraform AWS. | O plano explica que `cloud_audit` audita uma conta real, não os arquivos. |
| "1 deles foram apontados…" | Texto corrigido. |

## Conclusões

- O Athos roda de ponta a ponta num projeto real (1.500 arquivos) em poucos minutos, sem vazar
  segredos e sem deixar containers para trás.
- Ele é bom no que as ferramentas automáticas fazem bem: **dependências vulneráveis, segredos,
  configuração de infraestrutura e injeções clássicas**.
- Ele **não substitui** revisão humana nem pentest: a maior parte das falhas do Juice Shop é de
  lógica e de controle de acesso. Os relatórios já dizem isso; esta validação dá o número
  (26% dos trechos marcados encontrados na linha).
