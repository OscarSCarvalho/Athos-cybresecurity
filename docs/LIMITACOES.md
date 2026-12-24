# Limitações do Athos

O Athos é uma auditoria **automatizada e parcial**. Ele não é certificação de segurança e não
substitui revisão humana nem pentest. Esta lista junta o que foi medido nas validações
([VALIDACAO](VALIDACAO.md), [SEGURANCA](SEGURANCA.md)) e o que já constava nos relatórios.

## O que as ferramentas não enxergam

- **Falhas de lógica e de controle de acesso** (rota de admin exposta, regra de senha fraca,
  perguntas de segurança fracas, fluxos de pagamento): no Juice Shop, 19 dos 25 trechos não
  detectados eram desse tipo.
- **Fluxos de dados entre arquivos e funções**: o Semgrep CE e o Bandit analisam padrões
  locais. No Juice Shop, XSS no Angular, NoSQL e redirecionamento aberto passaram.
- **Linguagens sem regras**: Solidity e outras ficam fora do alcance.
- **Dependências**: o achado diz que a versão é vulnerável, não que a falha é explorável no
  projeto. Sem lockfile, versões exatas e dependências indiretas podem faltar. Pacotes
  maliciosos sem aviso publicado (typosquatting) não aparecem.
- **Segredos**: no modo padrão (`dir`), só os arquivos atuais; o histórico do git exige `mode: git`.

## Testes dinâmicos (web, API, mobile, cloud)

- **ZAP só passivo**, com o spider tradicional: em SPAs (Angular, React, Vue) ele enxerga poucas
  páginas. Sem scan ativo, sem login (testes autenticados) e sem testes de TLS.
- **Schemathesis só GET/HEAD** por padrão; APIs que só têm escrita não são testadas sem
  `allow_write_methods: true`.
- **Mobile só estático** (manifestos e MobSF sem rede); sem emulador nem Frida; IPA real não testado.
- **Cloud só AWS**, somente leitura, nas regiões e serviços aprovados; um scan não cobre a conta inteira.

## Ambiente e operação

- **Internet**: o Semgrep (`p/default`), o OSV-Scanner, o Trivy e o Kubescape baixam regras ou
  consultam bancos públicos. Sem rede, a ferramenta deve aparecer como falha e o relatório
  executivo avisa "resultado incompleto" (comportamento conferido com o OSV-Scanner na Fase 8a;
  antes da correção, ele aparecia como "0 achados").
- **Windows**: Semgrep, Checkov, MobSF e Prowler rodam pelo Docker; o Docker Desktop precisa
  estar ligado.
- **Arquivos de teste/exemplo** são marcados e vão para o fim da fila, mas não somem: segredos
  reais às vezes vazam em testes.
- **Correlação e reteste** casam achados por regra e arquivo; mudanças grandes no código podem
  fazer o mesmo problema aparecer como "corrigido" + "novo". Na triagem, na dúvida, a decisão
  não se aplica e o achado volta a aparecer.
- **Recomendações automáticas**: conferir se fazem sentido para o projeto antes de aplicar.
