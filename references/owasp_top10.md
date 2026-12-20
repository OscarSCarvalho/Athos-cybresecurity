# OWASP Top 10:2025 — referência rápida

Fonte oficial: https://owasp.org/Top10/2025/

| ID | Categoria | Exemplos de CWE | Ferramentas Athos |
| --- | --- | --- | --- |
| A01:2025 | Broken Access Control | CWE-284, CWE-639, CWE-918 (SSRF) | Semgrep (parcial), ZAP (futuro) |
| A02:2025 | Security Misconfiguration | CWE-16, CWE-611 | Checkov, Trivy (futuro) |
| A03:2025 | Software Supply Chain Failures | CWE-1104, CWE-1395 | OSV-Scanner, Trivy (futuro) |
| A04:2025 | Cryptographic Failures | CWE-327, CWE-328, CWE-330 | Semgrep |
| A05:2025 | Injection | CWE-78, CWE-79, CWE-89, CWE-95 | Semgrep, ZAP (futuro) |
| A06:2025 | Insecure Design | CWE-209, CWE-256 | Revisão manual |
| A07:2025 | Authentication Failures | CWE-287, CWE-798 (credencial fixa) | Gitleaks, Semgrep |
| A08:2025 | Software or Data Integrity Failures | CWE-502, CWE-829 | Semgrep |
| A09:2025 | Security Logging and Alerting Failures | CWE-117, CWE-778 | Revisão manual |
| A10:2025 | Mishandling of Exceptional Conditions | CWE-703, CWE-755 | Semgrep (parcial) |

## Como usar
- Classifique cada achado na categoria mais próxima e cite-a no relatório.
- O Top 10 é um documento de conscientização, não uma lista de verificação completa.
  Para requisitos verificáveis, a referência é o OWASP ASVS 5.0 (fase futura).
