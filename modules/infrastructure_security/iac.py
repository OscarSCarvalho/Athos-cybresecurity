"""Partes comuns dos adaptadores de infraestrutura como código (Checkov, Trivy, Kubescape e a
verificação embutida de docker-compose).

As três ferramentas têm centenas de regras, muitas iguais com nomes diferentes (ex.: "container
privilegiado" é CKV_K8S_16 no Checkov, KSV-0017 no Trivy e C-0057 no Kubescape). O catálogo
CHECKS junta as equivalentes num ID do Athos, com título em português e severidade própria.
O fingerprint usa (arquivo, recurso, verificação), não a ferramenta: a mesma falha apontada
por mais de uma ferramenta vira um achado só.

Recurso: para Terraform/CloudFormation é o endereço do recurso (ex.: aws_security_group.web);
para Dockerfile, docker-compose e Kubernetes o próprio arquivo (um arquivo Kubernetes com vários
workloads junta a mesma falha num achado só).

Regras sem equivalente no catálogo mantêm o ID da ferramenta. Severidade delas: a do Trivy e a
do Kubescape; o Checkov gratuito não informa severidade, então vira Low (veja config/severity.yaml).
"""
from __future__ import annotations

from scripts.common import finding_id, redact, sha256

CIS_DOCKER = "https://docs.docker.com/develop/security-best-practices/"
K8S_PSS = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
AWS_SEC = "https://docs.aws.amazon.com/securityhub/latest/userguide/fsbp-standard.html"

# id -> título, severidade Athos, CWE, recomendação, referência e regras equivalentes por ferramenta
CHECKS = {
    # --------------------------- Dockerfile --------------------------- #
    "docker_latest_tag": {
        "title": "Imagem base sem versão fixa (:latest ou sem tag)", "severity": "Low", "cwe": "CWE-1357",
        "recommendation": "Use uma versão fixa da imagem base (ex.: python:3.12-slim) ou o digest sha256.",
        "ref": CIS_DOCKER, "checkov": ["CKV_DOCKER_7"], "trivy": ["DS-0001"]},
    "docker_root_user": {
        "title": "Container roda como root (Dockerfile sem USER)", "severity": "Medium", "cwe": "CWE-250",
        "recommendation": "Crie um usuário sem privilégios e use 'USER app' antes do CMD.",
        "ref": CIS_DOCKER, "checkov": ["CKV_DOCKER_3", "CKV_DOCKER_8"], "trivy": ["DS-0002"]},
    "docker_ssh_port": {
        "title": "Porta SSH (22) exposta pelo container", "severity": "Medium", "cwe": "CWE-284",
        "recommendation": "Remova o SSH do container; use 'docker exec' ou 'kubectl exec' para acesso.",
        "ref": CIS_DOCKER, "checkov": ["CKV_DOCKER_1"], "trivy": ["DS-0004"]},
    "docker_no_healthcheck": {
        "title": "Dockerfile sem HEALTHCHECK", "severity": "Low", "cwe": None,
        "recommendation": "Adicione HEALTHCHECK para o orquestrador detectar o container travado.",
        "ref": CIS_DOCKER, "checkov": ["CKV_DOCKER_2"], "trivy": ["DS-0026"]},
    "docker_add_instruction": {
        "title": "Dockerfile usa ADD (pode baixar arquivos remotos sem verificação)", "severity": "Low",
        "cwe": "CWE-494", "recommendation": "Use COPY para arquivos locais; para downloads, baixe e confira o hash.",
        "ref": CIS_DOCKER, "checkov": ["CKV_DOCKER_4"], "trivy": ["DS-0005"]},
    "docker_secret_in_env": {
        "title": "Segredo definido em ENV/ARG do Dockerfile", "severity": "High", "cwe": "CWE-798",
        "recommendation": "Não grave segredos na imagem; passe-os em tempo de execução (secrets do orquestrador).",
        "ref": CIS_DOCKER, "trivy": ["DS-0031"]},
    "docker_apt_recommends": {
        "title": "apt-get sem --no-install-recommends (pacotes desnecessários na imagem)", "severity": "Low",
        "cwe": None, "recommendation": "Use 'apt-get install --no-install-recommends' para reduzir a imagem.",
        "ref": CIS_DOCKER, "trivy": ["DS-0029"]},
    # --------------------------- Kubernetes --------------------------- #
    "k8s_privileged": {
        "title": "Container Kubernetes privilegiado", "severity": "High", "cwe": "CWE-250",
        "recommendation": "Remova 'privileged: true'; conceda só as capabilities realmente necessárias.",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_16"], "trivy": ["KSV-0017"], "kubescape": ["C-0057"]},
    "k8s_privilege_escalation": {
        "title": "Container pode elevar privilégios (allowPrivilegeEscalation)", "severity": "Medium",
        "cwe": "CWE-269", "recommendation": "Defina securityContext.allowPrivilegeEscalation: false.",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_20"], "trivy": ["KSV-0001"], "kubescape": ["C-0016"]},
    "k8s_host_network": {
        "title": "Pod usa a rede do servidor (hostNetwork)", "severity": "High", "cwe": "CWE-668",
        "recommendation": "Remova 'hostNetwork: true'; exponha portas por Service.",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_19"], "trivy": ["KSV-0009"], "kubescape": ["C-0041"]},
    "k8s_host_path": {
        "title": "Pod monta pastas do servidor (hostPath)", "severity": "High", "cwe": "CWE-668",
        "recommendation": "Evite hostPath; use volumes gerenciados (PVC). Se inevitável, monte só leitura.",
        "ref": K8S_PSS, "trivy": ["KSV-0023", "KSV-0121"], "kubescape": ["C-0045", "C-0048"]},
    "k8s_run_as_root": {
        "title": "Container Kubernetes pode rodar como root", "severity": "Medium", "cwe": "CWE-250",
        "recommendation": "Defina runAsNonRoot: true e um runAsUser diferente de 0.",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_23"], "trivy": ["KSV-0012", "KSV-0105"], "kubescape": ["C-0013"]},
    "k8s_low_uid": {
        "title": "Container roda com UID/GID baixo (pode coincidir com usuários do servidor)", "severity": "Low",
        "cwe": None, "recommendation": "Use runAsUser/runAsGroup acima de 10000.",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_40"], "trivy": ["KSV-0020", "KSV-0021"]},
    "k8s_readonly_fs": {
        "title": "Sistema de arquivos do container não é somente leitura", "severity": "Low", "cwe": None,
        "recommendation": "Defina readOnlyRootFilesystem: true e use volumes para o que precisa de escrita.",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_22"], "trivy": ["KSV-0014"], "kubescape": ["C-0017"]},
    "k8s_resource_limits": {
        "title": "Container sem limites/reservas de CPU e memória", "severity": "Low", "cwe": "CWE-770",
        "recommendation": "Defina resources.requests e resources.limits de CPU e memória.",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_10", "CKV_K8S_11", "CKV_K8S_12", "CKV_K8S_13"],
        "trivy": ["KSV-0011", "KSV-0015", "KSV-0016", "KSV-0018"],
        "kubescape": ["C-0004", "C-0009", "C-0050", "C-0268", "C-0269", "C-0270", "C-0271"]},
    "k8s_probes": {
        "title": "Container sem liveness/readiness probe", "severity": "Low", "cwe": None,
        "recommendation": "Configure livenessProbe e readinessProbe.",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_8", "CKV_K8S_9"], "kubescape": ["C-0018", "C-0056"]},
    "k8s_latest_tag": {
        "title": "Imagem do container sem versão fixa (:latest)", "severity": "Low", "cwe": "CWE-1357",
        "recommendation": "Use uma versão fixa da imagem ou o digest sha256.",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_14"], "trivy": ["KSV-0013"]},
    "k8s_capabilities": {
        "title": "Container não remove as capabilities do Linux", "severity": "Low", "cwe": "CWE-250",
        "recommendation": "Use securityContext.capabilities.drop: [ALL] e adicione só as necessárias.",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_28", "CKV_K8S_37"], "trivy": ["KSV-0003", "KSV-0004", "KSV-0106"],
        "kubescape": ["C-0055"]},
    "k8s_seccomp": {
        "title": "Container sem perfil seccomp", "severity": "Low", "cwe": None,
        "recommendation": "Defina securityContext.seccompProfile.type: RuntimeDefault.",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_31"], "trivy": ["KSV-0030", "KSV-0104"], "kubescape": ["C-0210"]},
    "k8s_default_namespace": {
        "title": "Workload no namespace 'default'", "severity": "Low", "cwe": None,
        "recommendation": "Crie um namespace próprio para a aplicação.",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_21"], "trivy": ["KSV-0110"], "kubescape": ["C-0061"]},
    "k8s_service_account_token": {
        "title": "Token da service account montado sem necessidade", "severity": "Low", "cwe": None,
        "recommendation": "Defina automountServiceAccountToken: false quando o pod não usa a API do Kubernetes.",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_38"], "kubescape": ["C-0034", "C-0190"]},
    "k8s_network_policy": {
        "title": "Pod sem NetworkPolicy (tráfego liberado entre pods)", "severity": "Low", "cwe": None,
        "recommendation": "Crie NetworkPolicies limitando quem pode falar com o pod.",
        "ref": K8S_PSS, "checkov": ["CKV2_K8S_6"], "kubescape": ["C-0030", "C-0260"]},
    "k8s_security_context": {
        "title": "Pod/container sem securityContext", "severity": "Low", "cwe": None,
        "recommendation": "Defina securityContext no pod e no container (runAsNonRoot, capabilities, seccomp).",
        "ref": K8S_PSS, "checkov": ["CKV_K8S_29"], "trivy": ["KSV-0118"], "kubescape": ["C-0211"]},
    "k8s_image_signature": {
        "title": "Assinatura da imagem do container não verificada", "severity": "Low", "cwe": "CWE-347",
        "recommendation": "Assine as imagens (ex.: cosign) e valide a assinatura na admissão do cluster.",
        "ref": K8S_PSS, "kubescape": ["C-0236", "C-0237"]},
    "k8s_trusted_registry": {
        "title": "Imagem de registro não restrito a uma lista confiável", "severity": "Low", "cwe": None,
        "recommendation": "Use imagens só de registros aprovados pela empresa e bloqueie os demais na admissão.",
        "ref": K8S_PSS, "trivy": ["KSV-0125"]},
    # --------------------------- Terraform (AWS) --------------------------- #
    "aws_s3_public_access": {
        "title": "Bucket S3 sem bloqueio de acesso público", "severity": "High", "cwe": "CWE-284",
        "recommendation": "Ative os quatro bloqueios do aws_s3_bucket_public_access_block (true).",
        "ref": AWS_SEC, "checkov": ["CKV_AWS_53", "CKV_AWS_54", "CKV_AWS_55", "CKV_AWS_56"],
        "trivy": ["AWS-0086", "AWS-0087", "AWS-0091", "AWS-0093"]},
    "aws_sg_open_admin_port": {
        "title": "Security group libera SSH/RDP para a internet (0.0.0.0/0)", "severity": "High", "cwe": "CWE-284",
        "recommendation": "Restrinja o acesso administrativo a IPs conhecidos ou use um bastion/VPN.",
        "ref": AWS_SEC, "checkov": ["CKV_AWS_24", "CKV_AWS_25"], "trivy": ["AWS-0107"]},
    "aws_sg_open_egress": {
        "title": "Security group libera saída para qualquer destino", "severity": "Low", "cwe": None,
        "recommendation": "Limite a saída aos destinos e portas que a aplicação usa.",
        "ref": AWS_SEC, "checkov": ["CKV_AWS_382"], "trivy": ["AWS-0104"]},
    "aws_sg_description": {
        "title": "Regra de security group sem descrição", "severity": "Low", "cwe": None,
        "recommendation": "Descreva cada regra (ajuda revisões de acesso).",
        "ref": AWS_SEC, "checkov": ["CKV_AWS_23"], "trivy": ["AWS-0124"]},
    "aws_rds_public": {
        "title": "Banco de dados RDS acessível pela internet", "severity": "High", "cwe": "CWE-284",
        "recommendation": "Use publicly_accessible = false e acesse o banco pela rede privada (VPC).",
        "ref": AWS_SEC, "checkov": ["CKV_AWS_17"], "trivy": ["AWS-0180"]},
    "aws_rds_unencrypted": {
        "title": "Banco de dados RDS sem criptografia em repouso", "severity": "Medium", "cwe": "CWE-311",
        "recommendation": "Use storage_encrypted = true (só pode ser definido na criação do banco).",
        "ref": AWS_SEC, "checkov": ["CKV_AWS_16"], "trivy": ["AWS-0080"]},
    "aws_s3_kms": {
        "title": "Bucket S3 sem criptografia com chave própria (KMS)", "severity": "Low", "cwe": "CWE-311",
        "recommendation": "Configure criptografia padrão com aws:kms e uma chave gerenciada por você.",
        "ref": AWS_SEC, "checkov": ["CKV_AWS_145"], "trivy": ["AWS-0132"]},
    "aws_s3_logging": {
        "title": "Bucket S3 sem log de acesso", "severity": "Low", "cwe": "CWE-778",
        "recommendation": "Ative o access logging do bucket.", "ref": AWS_SEC,
        "checkov": ["CKV_AWS_18"], "trivy": ["AWS-0089"]},
    "aws_s3_versioning": {
        "title": "Bucket S3 sem versionamento", "severity": "Low", "cwe": None,
        "recommendation": "Ative o versionamento (protege contra exclusão ou sobrescrita acidental).",
        "ref": AWS_SEC, "checkov": ["CKV_AWS_21"], "trivy": ["AWS-0090"]},
    "aws_rds_deletion_protection": {
        "title": "Banco RDS sem proteção contra exclusão", "severity": "Low", "cwe": None,
        "recommendation": "Use deletion_protection = true.", "ref": AWS_SEC,
        "checkov": ["CKV_AWS_293"], "trivy": ["AWS-0177"]},
    "aws_rds_iam_auth": {
        "title": "Banco RDS sem autenticação IAM", "severity": "Low", "cwe": None,
        "recommendation": "Use iam_database_authentication_enabled = true.", "ref": AWS_SEC,
        "checkov": ["CKV_AWS_161"], "trivy": ["AWS-0176"]},
    "aws_rds_performance_insights": {
        "title": "Banco RDS sem Performance Insights", "severity": "Low", "cwe": None,
        "recommendation": "Ative performance_insights_enabled.", "ref": AWS_SEC,
        "checkov": ["CKV_AWS_353"], "trivy": ["AWS-0133"]},
    # --------------------------- docker-compose (verificação embutida) --------------------------- #
    "compose_privileged": {
        "title": "Serviço do docker-compose roda privilegiado", "severity": "High", "cwe": "CWE-250",
        "recommendation": "Remova 'privileged: true'; use cap_add só com o necessário.", "ref": CIS_DOCKER},
    "compose_host_network": {
        "title": "Serviço do docker-compose usa a rede do servidor (network_mode: host)", "severity": "High",
        "cwe": "CWE-668", "recommendation": "Use as redes do compose e publique só as portas necessárias.",
        "ref": CIS_DOCKER},
    "compose_docker_socket": {
        "title": "Serviço do docker-compose monta o socket do Docker", "severity": "High", "cwe": "CWE-250",
        "recommendation": "Não monte /var/run/docker.sock: quem controla o socket controla o servidor.",
        "ref": CIS_DOCKER},
    "compose_db_port_exposed": {
        "title": "Banco de dados com porta publicada em todas as interfaces", "severity": "Medium", "cwe": "CWE-668",
        "recommendation": "Não publique a porta do banco ou limite a 127.0.0.1 (ex.: '127.0.0.1:5432:5432').",
        "ref": CIS_DOCKER},
    "compose_plaintext_secret": {
        "title": "Senha/segredo escrito direto no docker-compose", "severity": "Medium", "cwe": "CWE-798",
        "recommendation": "Use variáveis de um arquivo .env fora do git (${VAR}) ou docker secrets.",
        "ref": CIS_DOCKER},
    "compose_latest_tag": {
        "title": "Imagem do docker-compose sem versão fixa (:latest ou sem tag)", "severity": "Low",
        "cwe": "CWE-1357", "recommendation": "Use uma versão fixa da imagem (ex.: postgres:16.4).",
        "ref": CIS_DOCKER},
}

# (ferramenta, ID da regra) -> verificação do Athos
RULE_TO_CHECK = {(tool, rule): check for check, cfg in CHECKS.items()
                 for tool in ("checkov", "trivy", "kubescape") for rule in cfg.get(tool, [])}

CONTAINER_FILES = ("dockerfile", "docker-compose", "compose.y")


def category_for(file: str | None) -> str:
    """Dockerfile/compose -> container_security; Terraform, Kubernetes e demais -> infrastructure_security."""
    name = (file or "").lower().rsplit("/", 1)[-1]
    if name.startswith(CONTAINER_FILES) or name.endswith(".dockerfile"):
        return "container_security"
    return "infrastructure_security"


def build_finding(*, tool: str, tool_code: str, tool_version: str | None, rule_id: str, file: str,
                  resource: str | None, line: int | None, end_line: int | None, title: str, severity: str,
                  evidence: str, recommendation: str, references: list[str] | None = None,
                  cwe: str | None = None, check: str | None = None) -> dict:
    """Achado de IaC. Com `check` (ID do catálogo) usa o texto e a severidade do Athos."""
    if check:
        cfg = CHECKS[check]
        title, severity, recommendation, cwe = cfg["title"], cfg["severity"], cfg["recommendation"], cfg["cwe"]
        references = [cfg["ref"], *(references or [])]
        key = f"check:{check}"
    else:
        key = f"{tool}:{rule_id}"
    fp = sha256(f"iac|{file}|{resource or ''}|{key}")
    return {
        "id": finding_id(tool_code, fp),
        "title": redact(title)[:200] + (f" ({resource})" if resource else ""),
        "category": category_for(file),
        "severity": severity,
        "cve": None,
        "cwe": [cwe] if cwe else [],
        "cvss": None,
        "file": file,
        "location": {"start_line": line, "end_line": end_line or line, "endpoint": None},
        "evidence": redact(evidence),
        "impact": redact(title),
        "recommendation": redact(recommendation) or "-",
        "tool": {"name": tool, "version": tool_version, "rule_id": rule_id},
        "status": "Open",
        "verification": "detected",
        "fingerprint": fp,
        "references": list(dict.fromkeys(r for r in (references or []) if r))[:5],
        "owasp": ["A02:2025 - Security Misconfiguration"],
    }


def merge_same_fingerprint(findings: list[dict]) -> list[dict]:
    """Várias regras da MESMA ferramenta que caem na mesma verificação (ex.: limites de CPU e de
    memória) viram um achado, com os IDs de regra juntos na evidência."""
    merged: dict[str, dict] = {}
    for f in findings:
        first = merged.get(f["fingerprint"])
        if first is None:
            merged[f["fingerprint"]] = f
            continue
        rules = first["tool"]["rule_id"].split(", ")
        if f["tool"]["rule_id"] not in rules:
            first["tool"]["rule_id"] = ", ".join([*rules, f["tool"]["rule_id"]])
            first["evidence"] = f"{first['evidence']} | {f['evidence']}"[:1500]
    return list(merged.values())
