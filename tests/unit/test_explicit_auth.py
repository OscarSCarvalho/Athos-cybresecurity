"""Aprovação explícita de uso único para dast/api_testing."""
from datetime import date

import pytest
import yaml

from scripts.authorization import (AuthorizationError, check_explicit, is_local_host,
                                   mark_explicit_used, url_in_scope)

URL = "http://127.0.0.1:3000"


@pytest.fixture
def setup(tmp_path):
    entry = {"operation": "dast", "target_url": URL, "approved_by": "Fulano",
             "approved_at": "2026-12-23", "expires_at": "2026-12-31"}
    auth = {"authorized": True, "project": {"target_path": str(tmp_path)}, "approved_by": "Fulano",
            "environment": "laboratorio", "operations": [], "explicit_approvals": [entry]}
    return tmp_path, auth, entry


def check(setup, url=URL, op="dast", today=date(2026, 12, 23)):
    target, auth, _ = setup
    return check_explicit(op, target, url, auth, today=today)


def test_aprovacao_valida_devolve_a_entrada(setup):
    assert check(setup) is setup[2]
    assert check(setup, url=URL + "/app/page")["target_url"] == URL   # caminho dentro do aprovado


@pytest.mark.parametrize("change, msg", [
    ({"used_at": "2026-12-23T10:00:00+00:00"}, "já usada"),
    ({"approved_by": ""}, "sem responsável"),
    ({"expires_at": ""}, "sem validade"),
    ({"expires_at": "2026-12-22"}, "expirada"),
])
def test_bloqueios_da_entrada(setup, change, msg):
    setup[2].update(change)
    with pytest.raises(AuthorizationError, match=msg):
        check(setup)


@pytest.mark.parametrize("url", ["http://127.0.0.1:3001", "https://127.0.0.1:3000", "http://localhost:3000",
                                 "http://10.0.0.5:3000"])
def test_url_fora_do_escopo(setup, url):
    with pytest.raises(AuthorizationError, match="fora das aprovações"):
        check(setup, url=url)


def test_sem_url_ou_url_invalida(setup):
    with pytest.raises(AuthorizationError, match="--target-url"):
        check(setup, url=None)
    with pytest.raises(AuthorizationError, match="inválida"):
        check(setup, url="ftp://127.0.0.1")


def test_sem_aprovacao_para_a_operacao(setup):
    with pytest.raises(AuthorizationError, match="Sem aprovação explícita para 'api_testing'"):
        check(setup, op="api_testing")


def test_operacoes_que_nao_sao_explicitas(setup):
    with pytest.raises(AuthorizationError, match="'initial'"):
        check(setup, op="sast")
    with pytest.raises(AuthorizationError, match="'specific'"):
        check(setup, op="exploitation")


def test_projeto_precisa_de_autorizacao_inicial(setup):
    setup[1]["authorized"] = False
    with pytest.raises(AuthorizationError, match="authorized"):
        check(setup)


def test_alvo_externo_exige_allow_external(setup):
    setup[2]["target_url"] = "https://exemplo.com.br"
    with pytest.raises(AuthorizationError, match="allow_external"):
        check(setup, url="https://exemplo.com.br")
    setup[2]["allow_external"] = True
    assert check(setup, url="https://exemplo.com.br/loja")


def test_api_testing_nao_roda_em_producao(setup):
    setup[2]["operation"] = "api_testing"
    setup[1]["environment"] = "producao"
    with pytest.raises(AuthorizationError, match="produção"):
        check(setup, op="api_testing")


def test_uso_unico_gravado_no_arquivo(setup, tmp_path):
    _, auth, entry = setup
    path = tmp_path / "auth.yaml"
    mark_explicit_used(entry, auth, path)
    saved = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert saved["explicit_approvals"][0]["used_at"]
    with pytest.raises(AuthorizationError, match="já usada"):
        check(setup)


def test_segunda_aprovacao_valida_e_usada_quando_a_primeira_ja_foi(setup):
    _, auth, entry = setup
    entry["used_at"] = "2026-12-23T10:00:00+00:00"
    nova = {**entry, "used_at": None, "approved_at": "2026-12-23"}
    auth["explicit_approvals"].append(nova)
    assert check(setup) is nova


@pytest.mark.parametrize("host, local", [("localhost", True), ("127.0.0.1", True), ("::1", True),
                                         ("192.168.0.10", True), ("10.1.2.3", True), ("app.localhost", True),
                                         ("8.8.8.8", False), ("exemplo.com", False), ("juice.local", False)])
def test_is_local_host(host, local):
    assert is_local_host(host) is local


def test_url_in_scope_respeita_caminho():
    assert url_in_scope("http://h:80/app/x", "http://h/app")
    assert not url_in_scope("http://h/application", "http://h/app")
    assert url_in_scope("http://h/", "http://h")
