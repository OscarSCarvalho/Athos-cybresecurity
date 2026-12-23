"""Aprovação explícita de uso único com alvo CONTA CLOUD (cloud_audit: perfil + número da conta).
Nenhum teste fala com a AWS: a conferência da conta é simulada (`account_of`)."""
from datetime import date

import pytest

from scripts import prowler_scan
from scripts.authorization import AuthorizationError, check_explicit, check_explicit_cloud

TODAY = date(2026, 12, 23)
ACCOUNT = "123456789012"           # número fictício (o real nunca vai para arquivos versionados)


@pytest.fixture
def setup(tmp_path):
    entry = {"operation": "cloud_audit", "provider": "aws", "profile": "athos-prowler", "account_id": ACCOUNT,
             "regions": ["us-east-1"], "services": ["iam", "s3"],
             "approved_by": "Fulano", "approved_at": "2026-12-23", "expires_at": "2026-12-31"}
    auth = {"authorized": True, "project": {"target_path": str(tmp_path)}, "approved_by": "Fulano",
            "environment": "laboratorio", "operations": [], "explicit_approvals": [entry]}
    return tmp_path, auth, entry


def check(setup, profile="athos-prowler", account=ACCOUNT, op="cloud_audit"):
    target, auth, _ = setup
    asked = []

    def account_of(name):
        asked.append(name)
        return account

    entry = check_explicit_cloud(op, target, profile, auth, today=TODAY, account_of=account_of)
    assert asked == [profile]                    # a conta é conferida pelo perfil, pelo nome
    return entry


def test_aprovacao_valida(setup):
    assert check(setup) is setup[2]


def test_outra_conta_para_tudo(setup):
    with pytest.raises(AuthorizationError, match="outra conta.*Auditoria parada"):
        check(setup, account="210987654321")


@pytest.mark.parametrize("change, msg", [
    ({"used_at": "2026-12-23T10:00:00+00:00"}, "já usada"),
    ({"approved_by": ""}, "sem responsável"),
    ({"expires_at": ""}, "sem validade"),
    ({"expires_at": "2026-12-22"}, "expirada"),
    ({"provider": "gcp"}, "provedor não suportado"),
    ({"account_id": "1234"}, "account_id"),
    ({"regions": []}, "regions"),
    ({"services": "iam"}, "services"),
    ({"services": ["iam", "--fixer"]}, "valor inválido em services"),     # nunca vira opção do Prowler
    ({"regions": ["us-east-1 --push-to-cloud"]}, "valor inválido em regions"),
])
def test_aprovacao_invalida_bloqueia_sem_consultar_a_aws(setup, change, msg):
    target, auth, entry = setup
    entry.update(change)
    with pytest.raises(AuthorizationError, match=msg):
        check_explicit_cloud("cloud_audit", target, "athos-prowler", auth, today=TODAY,
                             account_of=lambda p: pytest.fail("não deveria consultar a AWS"))


def test_perfil_fora_da_aprovacao(setup):
    target, auth, _ = setup
    for profile, msg in [("outro-perfil", "fora das aprovações"), (None, "--cloud-profile"),
                         ("--fixer", "perfil inválido")]:
        with pytest.raises(AuthorizationError, match=msg):
            check_explicit_cloud("cloud_audit", target, profile, auth, today=TODAY,
                                 account_of=lambda p: pytest.fail("não deveria consultar a AWS"))


def test_sem_autorizacao_inicial(setup):
    target, auth, _ = setup
    auth["authorized"] = False
    with pytest.raises(AuthorizationError, match="autorização inicial"):
        check(setup)


def test_tipos_de_alvo_nao_se_misturam(setup):
    target, auth, _ = setup
    with pytest.raises(AuthorizationError, match="conta cloud"):
        check_explicit("cloud_audit", target, "http://127.0.0.1", auth, today=TODAY)
    with pytest.raises(AuthorizationError, match="uma URL"):
        check_explicit_cloud("dast", target, "athos-prowler", auth, today=TODAY, account_of=lambda p: ACCOUNT)


# --------------------------------------------------------------------------- #
# Comando do Prowler (sem Docker)
# --------------------------------------------------------------------------- #
def test_prowler_so_leitura_sem_fixer_e_sem_plataforma_paga(tmp_path):
    cmd = prowler_scan.build_docker_command("docker", tmp_path / "aws", tmp_path / "out", "prowlercloud/prowler:5.55.0",
                                            "athos-prowler-x", "athos-prowler", ["us-east-1"], ["iam", "s3"])
    assert cmd[cmd.index("-v") + 1].endswith(":/aws:ro")                    # credenciais só leitura
    assert cmd[cmd.index("--profile") + 1] == "athos-prowler"
    assert cmd[cmd.index("--region") + 1:cmd.index("--services")] == ["us-east-1"]
    assert "--rm" in cmd and "--ignore-exit-code-3" in cmd
    assert not any(p.startswith(("--fixer", "--push-to-cloud", "--shodan", "--slack")) for p in cmd)
    assert not any("api-key" in p.lower() or "API_KEY" in p for p in cmd)
    with pytest.raises(prowler_scan.ProwlerError):
        prowler_scan.build_docker_command("docker", tmp_path, tmp_path, "img", "n", "p", ["us-east-1"], ["--fixer"])


def test_prowler_sem_imagem_falha_com_dica(tmp_path, monkeypatch):
    monkeypatch.setattr(prowler_scan, "docker_image_present", lambda docker, image: False)
    (tmp_path / ".aws").mkdir()
    with pytest.raises(prowler_scan.ProwlerError, match="docker pull"):
        prowler_scan.scan("athos-prowler", ["us-east-1"], ["iam"], tmp_path / "out.json", aws_dir=tmp_path / ".aws")
