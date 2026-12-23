"""Infraestrutura como código: catálogo de equivalências, Checkov, Trivy config, Kubescape e a
verificação embutida de docker-compose (saídas reais do laboratório, já limpas)."""
import json

import pytest
import yaml

from conftest import INFRA_LAB, INFRA_SECRETS, load_raw
from modules.infrastructure_security import checkov_adapter, kubescape_adapter, trivy_config_adapter
from modules.infrastructure_security.iac import CHECKS, RULE_TO_CHECK, category_for
from scripts import checkov_scan, compose_check
from scripts.common import SEVERITY_ORDER
from scripts.normalize_results import dedupe, normalize


def _by_rule(findings):
    return {f["tool"]["rule_id"]: f for f in findings}


def _all_iac(target=INFRA_LAB):
    return (normalize("trivy-config", load_raw("trivy_config_report.json", target), target)
            + normalize("checkov", load_raw("checkov_report.json", target), target)
            + normalize("kubescape", load_raw("kubescape_report.json", target), target)
            + normalize("compose-config", compose_check.scan(target), target))


# --------------------------------------------------------------------------- #
# Catálogo
# --------------------------------------------------------------------------- #
def test_catalogo_consistente():
    seen = {}
    for check, cfg in CHECKS.items():
        assert cfg["severity"] in SEVERITY_ORDER and cfg["title"] and cfg["recommendation"]
        for tool in ("checkov", "trivy", "kubescape"):
            for rule in cfg.get(tool, []):
                assert (tool, rule) not in seen, f"{rule} em {seen.get((tool, rule))} e {check}"
                seen[(tool, rule)] = check
    assert RULE_TO_CHECK == seen
    assert RULE_TO_CHECK[("kubescape", "C-0057")] == RULE_TO_CHECK[("trivy", "KSV-0017")] == "k8s_privileged"


def test_categoria_por_arquivo():
    assert category_for("Dockerfile") == category_for("app/api.dockerfile") == "container_security"
    assert category_for("deploy/docker-compose.yml") == category_for("compose.yaml") == "container_security"
    assert category_for("terraform/main.tf") == category_for("k8s/deploy.yaml") == "infrastructure_security"


# --------------------------------------------------------------------------- #
# Adaptadores (saídas reais)
# --------------------------------------------------------------------------- #
def test_trivy_config():
    findings = normalize("trivy-config", load_raw("trivy_config_report.json", INFRA_LAB), INFRA_LAB)
    by = _by_rule(findings)
    assert len(findings) == 33
    assert by["DS-0031"]["severity"] == "High" and by["DS-0031"]["title"] == "Segredo definido em ENV/ARG do Dockerfile"
    assert by["DS-0029"]["severity"] == "Low"                         # Trivy diz HIGH; catálogo do Athos: Low
    assert by["AWS-0077"]["severity"] == "Medium"                     # fora do catálogo: severidade do Trivy
    assert by["AWS-0107"]["title"].endswith("(aws_security_group.web)")
    assert by["AWS-0107"]["location"]["start_line"] == 26 and by["AWS-0107"]["file"] == "terraform/main.tf"
    assert by["DS-0031"]["category"] == "container_security"
    assert "KSV-0011, KSV-0015, KSV-0016, KSV-0018" in by                # limites juntos num achado
    raw = {"Results": [{"Misconfigurations": [{"CauseMetadata": {"Code": {"Lines": [INFRA_SECRETS[0]]}}}]}]}
    assert INFRA_SECRETS[0] not in json.dumps(trivy_config_adapter.sanitize_raw(raw))


def test_checkov():
    raw = load_raw("checkov_report.json", INFRA_LAB)
    findings = normalize("checkov", raw, INFRA_LAB)
    by = _by_rule(findings)
    assert len(findings) == 44
    assert by["CKV_AWS_24"]["severity"] == "High"                      # catálogo do Athos
    assert by["CKV2_AWS_61"]["severity"] == "Low"                      # sem severidade no Checkov gratuito
    assert by["CKV_DOCKER_4"]["file"] == "Dockerfile" and by["CKV_DOCKER_4"]["location"]["start_line"] == 4
    assert all(f["tool"]["version"] == "3.4.16" for f in findings)
    assert checkov_adapter.tool_version(raw) == "3.4.16"
    k8s = [f for f in findings if f["file"] == "k8s/deployment.yaml"]
    assert k8s and not any("(" in f["title"] and "Deployment" in f["title"] for f in k8s)   # sem recurso no K8s


def test_checkov_sanitize_remove_recurso_e_codigo():
    raw = [{"check_type": "terraform", "summary": {"failed": 1},
            "results": {"passed_checks": [{"check_id": "X"}], "failed_checks": [{
                "check_id": "CKV_AWS_17", "check_name": "RDS público", "file_path": "/main.tf",
                "file_line_range": [1, 9], "resource": "aws_db_instance.banco",
                "check_result": {"result": "FAILED", "entity": {"password": [INFRA_SECRETS[2]]}},
                "code_block": [[3, f'password = "{INFRA_SECRETS[2]}"']]}]}}]
    clean = checkov_adapter.sanitize_raw(raw)
    assert INFRA_SECRETS[2] not in json.dumps(clean)
    assert clean[0]["failed_checks"][0]["resource"] == "aws_db_instance.banco" and "results" not in clean[0]
    assert normalize("checkov", clean, INFRA_LAB)[0]["title"].startswith("Banco de dados RDS acessível")


def test_kubescape():
    findings = normalize("kubescape", load_raw("kubescape_report.json", INFRA_LAB), INFRA_LAB)
    by = _by_rule(findings)
    assert len(findings) == 16
    assert {f["file"] for f in findings} == {"k8s/deployment.yaml"}
    assert by["C-0057"]["severity"] == "High"
    assert by["C-0236, C-0237"]["severity"] == "Low"                    # assinatura de imagem: Low no catálogo
    assert by["C-0077"]["severity"] == "Low"                            # fora do catálogo: severidade do Kubescape
    assert "Deployment/athos-lab" in by["C-0057"]["evidence"]


def test_kubescape_sanitize():
    raw = {"resources": [{"resourceID": "r", "object": {"env": INFRA_SECRETS[0]}}],
           "summaryDetails": {"controls": {"C-1": {"status": "failed"}, "C-2": {"status": "passed"}}},
           "results": [{"resourceID": "r", "controls": [
               {"controlID": "C-1", "status": {"status": "failed"},
                "evidence": [{"path": "spec.env[0].value", "value": INFRA_SECRETS[0]}],
                "rules": [{"controlConfigurations": {"x": [INFRA_SECRETS[0]]}}]},
               {"controlID": "C-2", "status": {"status": "passed"}}]}]}
    clean = kubescape_adapter.sanitize_raw(raw)
    assert INFRA_SECRETS[0] not in json.dumps(clean)
    assert list(clean["summaryDetails"]["controls"]) == ["C-1"]
    assert [c["controlID"] for c in clean["results"][0]["controls"]] == ["C-1"]


def test_as_quatro_ferramentas_nao_duplicam():
    findings = _all_iac()
    unique = dedupe(findings)
    assert len(findings) == 97 and len(unique) == 55
    privileged = [f for f in unique if f["title"] == "Container Kubernetes privilegiado"]
    assert len(privileged) == 1 and privileged[0]["tool"]["name"] == "trivy-config"   # 1ª ferramenta fica
    high = sorted(f["title"] for f in unique if f["severity"] == "High")
    assert len(high) == 8 and "Pod monta pastas do servidor (hostPath)" in high
    assert not any(s in json.dumps(unique) for s in INFRA_SECRETS)


# --------------------------------------------------------------------------- #
# Verificação embutida de docker-compose
# --------------------------------------------------------------------------- #
def _compose(tmp_path, data):
    (tmp_path / "docker-compose.yml").write_text(yaml.safe_dump(data), encoding="utf-8")
    return sorted((i["id"], i["service"]) for i in compose_check.scan(tmp_path)["issues"])


def test_compose_laboratorio():
    raw = compose_check.scan(INFRA_LAB)
    assert sorted((i["id"], i["service"]) for i in raw["issues"]) == [
        ("compose_db_port_exposed", "db"), ("compose_latest_tag", "db"), ("compose_plaintext_secret", "db"),
        ("compose_privileged", "app")]
    assert not any(s in json.dumps(raw) for s in INFRA_SECRETS)
    secret = next(i for i in raw["issues"] if i["id"] == "compose_plaintext_secret")
    assert "POSTGRES_PASSWORD" in secret["detail"] and secret["line"] == 10


def test_compose_seguro_nao_gera_achados(tmp_path):
    data = {"services": {
        "db": {"image": "postgres:16.4", "ports": ["127.0.0.1:5432:5432"],
               "environment": {"POSTGRES_PASSWORD": "${DB_PASSWORD}", "POSTGRES_PASSWORD_FILE": "/run/secrets/db"}},
        "cache": {"image": "redis:7.4@sha256:abc", "ports": [{"target": 6379, "published": 6379, "host_ip": "127.0.0.1"}]},
        "app": {"build": ".", "ports": ["8000:8000"], "environment": ["DEBUG=0", "API_TOKEN"]}}}
    assert _compose(tmp_path, data) == []


def test_compose_falhas_graves(tmp_path):
    data = {"services": {
        "agente": {"image": "portainer/agent:2.21", "network_mode": "host",
                   "volumes": ["/var/run/docker.sock:/var/run/docker.sock"]},
        "mongo": {"image": "mongo", "ports": [{"target": 27017, "published": 27017}],
                  "environment": ["MONGO_INITDB_ROOT_PASSWORD=valor-literal"]}}}
    assert _compose(tmp_path, data) == [
        ("compose_db_port_exposed", "mongo"), ("compose_docker_socket", "agente"),
        ("compose_host_network", "agente"), ("compose_latest_tag", "mongo"), ("compose_plaintext_secret", "mongo")]


def test_compose_invalido_e_ignorado(tmp_path):
    (tmp_path / "compose.yaml").write_text("services: [quebrado", encoding="utf-8")
    assert compose_check.scan(tmp_path)["issues"] == []
    assert compose_check.main([str(tmp_path / "nao-existe"), "--output", str(tmp_path / "x.json")]) == 2


# --------------------------------------------------------------------------- #
# Execução do Checkov (sem Docker)
# --------------------------------------------------------------------------- #
def test_checkov_roda_sem_rede_e_so_leitura(tmp_path):
    cmd = checkov_scan.build_docker_command("docker", tmp_path, "bridgecrew/checkov:latest", "athos-checkov-x",
                                            ["node_modules"])
    assert cmd[cmd.index("--network") + 1] == "none"
    assert cmd[cmd.index("-v") + 1].endswith(":/src:ro")
    assert cmd[cmd.index("--skip-framework") + 1] == "secrets"
    assert "--soft-fail" in cmd and "--skip-path" in cmd
    assert not any("api-key" in part or "bc-api" in part for part in cmd)       # nunca usa a plataforma paga


def test_checkov_sem_imagem_falha_com_dica(tmp_path, monkeypatch):
    monkeypatch.setattr(checkov_scan, "docker_image_present", lambda docker, image: False)
    with pytest.raises(checkov_scan.CheckovError, match="docker pull"):
        checkov_scan.scan(tmp_path, tmp_path / "out.json")
