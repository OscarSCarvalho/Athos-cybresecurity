# App Android de laboratório (PROPOSITALMENTE vulnerável)

Fixture de testes da Fase 4 do Athos. Não é um app real: serve para a verificação embutida de
manifestos (`scripts/mobile_check.py`) e, compilado por `tests/fixtures/build_lab_apk.py`, para o
MobSF. Os valores "secretos" são falsos e não dão acesso a nada.

Falhas de propósito: `debuggable`, `allowBackup`, `usesCleartextTraffic`, network security config
com HTTP e certificados do usuário, componentes exportados sem permissão, `minSdk` 21, WebView com
JavaScript e interface exposta, MD5, AES/ECB, `Random` para token, SQL concatenado e log de senha.
