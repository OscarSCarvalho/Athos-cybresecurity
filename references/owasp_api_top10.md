# OWASP API Security Top 10 (2023) — referência rápida

Use para classificar achados de `api_security` (Schemathesis) e explicar o risco ao usuário.

| ID | Risco | Sinais típicos | Ferramenta no Athos |
| --- | --- | --- | --- |
| API1:2023 | Broken Object Level Authorization (BOLA) | Usuário acessa objeto de outro trocando o ID | Schemathesis ST402 (precisa de auth, fase futura) |
| API2:2023 | Broken Authentication | Operação protegida responde sem credencial | Schemathesis ST401 |
| API3:2023 | Broken Object Property Level Authorization | Campos sensíveis expostos ou alteráveis (mass assignment) | Revisão manual |
| API4:2023 | Unrestricted Resource Consumption | Sem limite de tamanho, paginação ou taxa | Revisão manual |
| API5:2023 | Broken Function Level Authorization | Usuário comum chama função de administrador | Revisão manual |
| API6:2023 | Unrestricted Access to Sensitive Business Flows | Fluxos (compra, cadastro) automatizáveis em massa | Revisão manual |
| API7:2023 | Server Side Request Forgery (SSRF) | API busca URL informada pelo usuário | Semgrep (parcial) |
| API8:2023 | Security Misconfiguration | Erros 5xx com detalhes, cabeçalhos ausentes, CORS aberto | Schemathesis ST101/ST102, ZAP, cabeçalhos |
| API9:2023 | Improper Inventory Management | Versões antigas/documentação de API expostas | Revisão manual |
| API10:2023 | Unsafe Consumption of APIs | Confiança cega em respostas de APIs de terceiros | Revisão manual |

## Códigos do Schemathesis usados pelo Athos

| Código | Significado | Severidade Athos |
| --- | --- | --- |
| ST101/ST102 | Erro 5xx com entrada gerada (entrada não tratada) | Medium |
| ST201/ST203 | API aceitou requisição que viola o contrato | Low |
| ST301/ST302 | Recurso apagado ainda disponível / criado não encontrado | Low |
| ST401 | Autenticação não exigida | High |
| ST402 | Bypass de autorização por objeto | High |
| ST103–ST116 e outros | Conformidade com o contrato OpenAPI | Informational |

Fonte: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
