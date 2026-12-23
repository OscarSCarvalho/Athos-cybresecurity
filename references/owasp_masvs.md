# OWASP MASVS v2 — referência rápida

Use para classificar achados de `mobile_security` (verificação embutida de manifestos e MobSF)
e explicar o risco ao usuário. O campo `owasp` do achado traz o controle (ex.: `MASVS-NETWORK-1`)
ou só a categoria (ex.: `MASVS-CRYPTO`) quando a origem é uma regra do MobSF.

| Controle | O que exige | Sinais típicos | Ferramenta no Athos |
| --- | --- | --- | --- |
| MASVS-STORAGE-1 | Guardar dados sensíveis com segurança | SharedPreferences/arquivos com senha em texto puro | MobSF (código) |
| MASVS-STORAGE-2 | Evitar vazamento de dados sensíveis | `allowBackup`, logs com dados sensíveis | Embutida, MobSF |
| MASVS-CRYPTO-1 | Criptografia forte e atual | MD5/SHA-1, AES/ECB, `Random` para tokens | MobSF (código) |
| MASVS-CRYPTO-2 | Gestão correta de chaves | Chaves e segredos dentro do pacote | MobSF (segredos, só nomes) |
| MASVS-AUTH-1/2/3 | Autenticação e autorização seguras | Biometria sem CryptoObject, sessão local | Revisão manual |
| MASVS-NETWORK-1 | Tráfego protegido por TLS | `usesCleartextTraffic`, NSC com HTTP ou certificados do usuário, ATS desligado | Embutida, MobSF |
| MASVS-NETWORK-2 | Fixação de identidade (pinning) | Sem certificate pinning em app crítico | MobSF (parcial), revisão manual |
| MASVS-PLATFORM-1 | IPC seguro | Activities, services, receivers e providers exportados sem permissão | Embutida, MobSF |
| MASVS-PLATFORM-2 | WebViews seguras | JavaScript ligado + `addJavascriptInterface`, conteúdo HTTP | MobSF (código) |
| MASVS-PLATFORM-3 | Interface segura | Dados sensíveis em screenshots, teclado com cache | Revisão manual |
| MASVS-CODE-1 | Plataforma atualizada | `minSdk` antigo (sem patches de segurança) | Embutida, MobSF |
| MASVS-CODE-2/3 | Atualização forçada e componentes atualizados | Bibliotecas nativas/SDKs vulneráveis | Revisão manual, SCA (Fase 2) |
| MASVS-CODE-4 | Validar entradas não confiáveis | SQL concatenado, deserialização insegura | MobSF (código) |
| MASVS-RESILIENCE-1/2 | Integridade da plataforma e do app | Certificado de debug, assinatura só v1 (Janus) | MobSF (certificado) |
| MASVS-RESILIENCE-3/4 | Dificultar análise estática e dinâmica | `debuggable=true`, sem ofuscação | Embutida, MobSF |
| MASVS-PRIVACY-1..4 | Minimizar e proteger dados pessoais | Permissões perigosas sem necessidade, trackers | MobSF (permissões) |

## Verificações embutidas do Athos

| ID | Severidade | MASVS | CWE |
| --- | --- | --- | --- |
| `android_debuggable` | High | MASVS-RESILIENCE-4 | CWE-489 |
| `android_allow_backup` / `android_allow_backup_unset` | Medium / Low | MASVS-STORAGE-2 | CWE-530 |
| `android_cleartext`, `android_nsc_cleartext` | Medium | MASVS-NETWORK-1 | CWE-319 |
| `android_nsc_user_certs` | Medium | MASVS-NETWORK-1 | CWE-295 |
| `android_exported_component` | Medium | MASVS-PLATFORM-1 | CWE-926 |
| `android_min_sdk` (abaixo de `mobile.min_sdk_recommended`) | Low | MASVS-CODE-1 | - |
| `ios_ats_arbitrary_loads` | Medium | MASVS-NETWORK-1 | CWE-319 |
| `ios_ats_web_content`, `ios_ats_insecure_domain` | Low | MASVS-NETWORK-1 | CWE-319 |

O MobSF usa os IDs antigos do MASVS v1 (`MSTG-CRYPTO-6`...). O Athos converte para a categoria
do v2 e guarda o ID antigo na evidência.

Fontes: https://mas.owasp.org/MASVS/ e https://mas.owasp.org/MASTG/
