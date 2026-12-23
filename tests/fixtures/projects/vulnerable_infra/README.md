# Infraestrutura de laboratório (PROPOSITALMENTE insegura)

Fixture de testes da Fase 5a do Athos (`iac_scan`). Nada aqui é aplicado em lugar nenhum:
os arquivos só são LIDOS por Checkov, Trivy e Kubescape. As "senhas" são falsas.

Falhas de propósito:
- `Dockerfile`: imagem `:latest`, roda como root (sem `USER`), senha em `ENV`, `ADD` de URL,
  porta SSH exposta, sem `HEALTHCHECK`;
- `docker-compose.yml`: container privilegiado, banco com porta aberta em todas as interfaces;
- `terraform/main.tf` (AWS): bucket S3 público e sem criptografia, SSH aberto para a internet,
  banco RDS público e sem criptografia;
- `k8s/deployment.yaml`: container privilegiado, roda como root, `hostPath`, `hostNetwork`,
  sem limites de CPU/memória, imagem `:latest`.
