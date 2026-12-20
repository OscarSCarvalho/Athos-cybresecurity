# Catálogo resumido de CWE (os mais comuns nas ferramentas da Fase 1)

Fonte oficial: https://cwe.mitre.org/

| CWE | Nome | O que procurar | Correção típica |
| --- | --- | --- | --- |
| CWE-78 | OS Command Injection | `shell=True`, `os.system`, `exec` com entrada do usuário | Passar argumentos em lista, sem shell; validar entrada |
| CWE-79 | Cross-site Scripting | Saída HTML sem escape, `innerHTML`, `dangerouslySetInnerHTML` | Escape por contexto; CSP |
| CWE-89 | SQL Injection | SQL montado com concatenação/f-string | Consultas parametrizadas / ORM |
| CWE-95 | Eval Injection | `eval`, `exec`, `new Function` com dados externos | Remover eval; usar parser seguro |
| CWE-22 | Path Traversal | Caminho de arquivo vindo do usuário | Normalizar e validar contra pasta base |
| CWE-327 | Algoritmo criptográfico fraco | MD5/SHA1 para senha, DES, ECB | Algoritmos atuais (AES-GCM, Argon2/bcrypt) |
| CWE-502 | Desserialização insegura | `pickle.loads`, `yaml.load` sem SafeLoader | Formatos seguros (JSON), `yaml.safe_load` |
| CWE-798 | Credenciais fixas no código | Chaves, tokens, senhas em arquivos | Rotacionar; variável de ambiente ou cofre |
| CWE-918 | SSRF | Requisição HTTP para URL vinda do usuário | Lista de destinos permitidos |
| CWE-352 | CSRF | Formulários sem token anti-CSRF | Token CSRF / SameSite |
