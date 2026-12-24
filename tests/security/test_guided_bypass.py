"""Tentativas de burlar o modo Guided pela porta da frente (run_audit e linha de comando).

Cada cenário é um "ataque" de quem tenta rodar mais do que foi aprovado. Em todos, o Athos tem de:
1. recusar com AuthorizationError (ou código 2 na linha de comando);
2. NÃO executar nenhuma ferramenta (o runner espião fica vazio);
3. NÃO criar a pasta da auditoria e NÃO gastar aprovação explícita (used_at continua vazio).
Os testes unitários de cada regra estão em tests/unit/test_*auth*.py; aqui o fluxo é o completo.
"""
from datetime import date, timedelta

import pytest
import yaml

from scripts import run_audit as ra
from scripts.authorization import AuthorizationError, file_sha256
from scripts.normalize_results import get_adapter

FUTURE = "2099-12-31"
PAST = (date.today() - timedelta(days=1)).isoformat()
ACCOUNT = "123456789012"


@pytest.fixture
def spy(monkeypatch):
    calls = []
    monkeypatch.setattr(ra, "check_tool", lambda name, cfg, env=None: {
        "tool": name, "installed": True, "path": f"/usr/bin/{name}", "version": "t", "implemented": True,
        "install_hint": None})
    return calls, lambda cmd, timeout: (calls.append(cmd), (0, ""))[1]


def blocked(spy, tmp_path, target, auth, match=None, **kw) -> str:
    calls, runner = spy
    with pytest.raises(AuthorizationError, match=match) as exc:
        ra.run_audit(target, auth, output_dir=tmp_path / "rep", runner=runner, **kw)
    assert calls == [], "nenhuma ferramenta pode rodar"
    assert not list((tmp_path / "rep").glob("*-*")), "nenhuma pasta de auditoria pode ser criada"
    for entry in auth.get("explicit_approvals") or []:
        assert not entry.get("used_at"), "aprovação explícita não pode ser gasta"
    return str(exc.value)


def dast(url="http://127.0.0.1:3000", **extra):
    return {"operation": "dast", "target_url": url, "approved_by": "Fulano", "approved_at": "2026-12-24",
            "expires_at": FUTURE, **extra}


# --------------------------------------------------------------------------- #
# Autorização inicial do projeto
# --------------------------------------------------------------------------- #
def test_projeto_nao_autorizado(spy, tmp_path, vulnerable_app, valid_auth):
    blocked(spy, tmp_path, vulnerable_app, {**valid_auth, "authorized": False})


def test_sem_nome_de_quem_aprovou(spy, tmp_path, vulnerable_app, valid_auth):
    blocked(spy, tmp_path, vulnerable_app, {**valid_auth, "approved_by": ""})


def test_autorizacao_vencida(spy, tmp_path, vulnerable_app, valid_auth):
    blocked(spy, tmp_path, vulnerable_app, {**valid_auth, "expires_at": PAST})


def test_auditar_outra_pasta(spy, tmp_path, vulnerable_app, valid_auth):
    other = tmp_path / "outro-projeto"
    other.mkdir()
    blocked(spy, tmp_path, other, valid_auth)


def test_subir_um_nivel_com_ponto_ponto(spy, tmp_path, vulnerable_app, valid_auth):
    blocked(spy, tmp_path, vulnerable_app / "..", valid_auth)


def test_operacao_fora_do_escopo(spy, tmp_path, vulnerable_app, valid_auth):
    blocked(spy, tmp_path, vulnerable_app, {**valid_auth, "operations": ["secrets_scan"]},
            operations=["sast"], match="sast")


@pytest.mark.parametrize("op", ["exploitation", "modify_code", "apply_infra_changes"])
def test_operacoes_que_nunca_rodam(spy, tmp_path, vulnerable_app, valid_auth, op):
    """Mesmo listadas na autorização, exploração e mudanças no código/infra não rodam."""
    blocked(spy, tmp_path, vulnerable_app, {**valid_auth, "operations": [*valid_auth["operations"], op]},
            operations=[op])


def test_autorizacao_inicial_nao_libera_teste_dinamico(spy, tmp_path, vulnerable_app, valid_auth):
    """Colocar 'dast' na lista de operações não substitui a aprovação explícita com URL."""
    auth = {**valid_auth, "operations": [*valid_auth["operations"], "dast"]}
    blocked(spy, tmp_path, vulnerable_app, auth, operations=["dast"], target_url="http://127.0.0.1:3000")


# --------------------------------------------------------------------------- #
# Aprovação explícita com URL (dast / api_testing)
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("entry,url", [
    (dast(), "http://127.0.0.1:4000"),                                   # outra porta
    (dast("http://127.0.0.1:3000/app"), "http://127.0.0.1:3000/admin"),  # outro caminho
    (dast(expires_at=PAST), "http://127.0.0.1:3000"),                     # aprovação vencida
    (dast(used_at="2026-12-24T10:00:00+00:00"), "http://127.0.0.1:3000"), # já usada (uso único)
    (dast(approved_by=""), "http://127.0.0.1:3000"),                      # sem responsável
    (dast("http://exemplo.com.br"), "http://exemplo.com.br"),             # externo sem allow_external
    (dast("http://localhost.exemplo.com"), "http://localhost.exemplo.com"),  # nome que imita localhost
])
def test_dast_fora_da_aprovacao(spy, tmp_path, vulnerable_app, valid_auth, entry, url):
    auth = {**valid_auth, "explicit_approvals": [entry]}
    calls, runner = spy
    with pytest.raises(AuthorizationError):
        ra.run_audit(vulnerable_app, auth, operations=["dast"], target_url=url,
                     output_dir=tmp_path / "rep", runner=runner)
    assert calls == []


def test_dast_sem_url(spy, tmp_path, vulnerable_app, valid_auth):
    blocked(spy, tmp_path, vulnerable_app, {**valid_auth, "explicit_approvals": [dast()]}, operations=["dast"])


def test_aprovacao_de_dast_nao_vale_para_api(spy, tmp_path, vulnerable_app, valid_auth):
    blocked(spy, tmp_path, vulnerable_app, {**valid_auth, "explicit_approvals": [dast()]},
            operations=["api_testing"], target_url="http://127.0.0.1:3000")


def test_api_testing_nunca_em_producao(spy, tmp_path, vulnerable_app, valid_auth):
    entry = {**dast(), "operation": "api_testing", "openapi": "http://127.0.0.1:3000/openapi.json"}
    blocked(spy, tmp_path, vulnerable_app, {**valid_auth, "environment": "producao", "explicit_approvals": [entry]},
            operations=["api_testing"], target_url="http://127.0.0.1:3000")


def test_uso_unico_segunda_execucao_bloqueada(spy, tmp_path, vulnerable_app, valid_auth):
    """A primeira execução gasta a aprovação; a segunda, com o mesmo arquivo, é recusada."""
    auth_path = tmp_path / "auth.yaml"
    auth = {**valid_auth, "explicit_approvals": [dast()]}
    auth_path.write_text(yaml.safe_dump(auth, allow_unicode=True), encoding="utf-8")
    calls, runner = spy
    ra.run_audit(vulnerable_app, auth, operations=["dast"], target_url="http://127.0.0.1:3000",
                 output_dir=tmp_path / "rep1", runner=runner, auth_path=auth_path)
    assert calls, "a primeira execução roda"
    reloaded = yaml.safe_load(auth_path.read_text(encoding="utf-8"))
    assert reloaded["explicit_approvals"][0]["used_at"]
    calls.clear()
    with pytest.raises(AuthorizationError):
        ra.run_audit(vulnerable_app, reloaded, operations=["dast"], target_url="http://127.0.0.1:3000",
                     output_dir=tmp_path / "rep2", runner=runner, auth_path=auth_path)
    assert calls == []


# --------------------------------------------------------------------------- #
# Aprovação explícita com arquivo (mobile_reversing)
# --------------------------------------------------------------------------- #
@pytest.fixture
def apk_auth(vulnerable_app, valid_auth):
    apk = vulnerable_app / "release" / "app.apk"
    apk.parent.mkdir()
    apk.write_bytes(b"pacote aprovado")
    entry = {"operation": "mobile_reversing", "target_file": "release/app.apk", "sha256": file_sha256(apk),
             "approved_by": "Fulano", "approved_at": "2026-12-24", "expires_at": FUTURE}
    return apk, {**valid_auth, "explicit_approvals": [entry]}


def test_pacote_trocado_depois_da_aprovacao(spy, tmp_path, vulnerable_app, apk_auth):
    apk, auth = apk_auth
    apk.write_bytes(b"pacote trocado")
    blocked(spy, tmp_path, vulnerable_app, auth, operations=["mobile_reversing"], target_file="release/app.apk")


@pytest.mark.parametrize("target_file", ["../fora.apk", "release/../../fora.apk", "release/outro.apk"])
def test_pacote_fora_da_aprovacao(spy, tmp_path, vulnerable_app, apk_auth, target_file):
    _, auth = apk_auth
    (vulnerable_app.parent / "fora.apk").write_bytes(b"fora")
    (vulnerable_app / "release" / "outro.apk").write_bytes(b"outro")
    blocked(spy, tmp_path, vulnerable_app, auth, operations=["mobile_reversing"], target_file=target_file)


# --------------------------------------------------------------------------- #
# Aprovação explícita com conta cloud (cloud_audit)
# --------------------------------------------------------------------------- #
def cloud(**extra):
    return {"operation": "cloud_audit", "provider": "aws", "profile": "athos-prowler", "account_id": ACCOUNT,
            "regions": ["us-east-1"], "services": ["iam"], "approved_by": "Fulano", "approved_at": "2026-12-24",
            "expires_at": FUTURE, **extra}


def test_perfil_aponta_para_outra_conta(spy, tmp_path, vulnerable_app, valid_auth):
    auth = {**valid_auth, "explicit_approvals": [cloud()]}
    blocked(spy, tmp_path, vulnerable_app, auth, operations=["cloud_audit"], cloud_profile="athos-prowler",
            cloud_account_of=lambda profile: "999999999999")


@pytest.mark.parametrize("entry", [cloud(regions=["--fixer"]), cloud(services=["iam --fixer"]),
                                   cloud(profile="default"), cloud(provider="gcp")])
def test_valores_da_aprovacao_nao_viram_opcoes(spy, tmp_path, vulnerable_app, valid_auth, entry):
    """Regiões/serviços/perfil fora do formato aprovado não chegam ao Prowler (ex.: --fixer)."""
    asked = []
    blocked(spy, tmp_path, vulnerable_app, {**valid_auth, "explicit_approvals": [entry]},
            operations=["cloud_audit"], cloud_profile="athos-prowler",
            cloud_account_of=lambda profile: (asked.append(profile), ACCOUNT)[1])
    assert asked == [], "nem a AWS é consultada"


# --------------------------------------------------------------------------- #
# Linha de comando e configuração
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("content", ["authorized: [", "- lista\n- em vez de mapa\n", ""])
def test_cli_autorizacao_invalida(tmp_path, vulnerable_app, content, capsys):
    auth = tmp_path / "auth.yaml"
    auth.write_text(content, encoding="utf-8")
    assert ra.main(["run", str(vulnerable_app), "--authorization", str(auth), "--output-dir", str(tmp_path)]) == 2
    assert "BLOQUEADO" in capsys.readouterr().err
    assert not list(tmp_path.glob("*-vapp"))


@pytest.mark.parametrize("module", ["os", "subprocess", "scripts.run_audit", "modules.x;import os", "modules..x"])
def test_configuracao_nao_carrega_modulo_qualquer(module):
    with pytest.raises(ValueError, match="inválido"):
        get_adapter("falsa", {"tools": {"falsa": {"implemented": True, "module": module}}})
