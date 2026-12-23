"""Aprovação explícita de uso único com alvo ARQUIVO (mobile_reversing: caminho + SHA-256)."""
from datetime import date

import pytest

from scripts.authorization import (AuthorizationError, check_explicit, check_explicit_file, file_sha256,
                                   resolve_target_file)

TODAY = date(2026, 12, 23)


@pytest.fixture
def setup(tmp_path):
    apk = tmp_path / "release" / "app.apk"
    apk.parent.mkdir()
    apk.write_bytes(b"conteudo do pacote")
    entry = {"operation": "mobile_reversing", "target_file": "release/app.apk", "sha256": file_sha256(apk),
             "approved_by": "Fulano", "approved_at": "2026-12-23", "expires_at": "2026-12-31"}
    auth = {"authorized": True, "project": {"target_path": str(tmp_path)}, "approved_by": "Fulano",
            "environment": "local", "operations": [], "explicit_approvals": [entry]}
    return tmp_path, auth, entry, apk


def check(setup, target_file="release/app.apk", op="mobile_reversing"):
    target, auth, _, _ = setup
    return check_explicit_file(op, target, target_file, auth, today=TODAY)


def test_aprovacao_valida(setup):
    assert check(setup) is setup[2]
    assert check(setup, target_file=str(setup[3])) is setup[2]          # caminho absoluto também vale
    setup[2]["target_file"] = str(setup[3])
    assert check(setup) is setup[2]                                     # aprovação com caminho absoluto


@pytest.mark.parametrize("change, msg", [
    ({"used_at": "2026-12-23T10:00:00+00:00"}, "já usada"),
    ({"approved_by": ""}, "sem responsável"),
    ({"expires_at": ""}, "sem validade"),
    ({"expires_at": "2026-12-22"}, "expirada"),
    ({"sha256": ""}, "sem sha256"),
    ({"sha256": "0" * 64}, "não confere"),
])
def test_bloqueios_da_entrada(setup, change, msg):
    setup[2].update(change)
    with pytest.raises(AuthorizationError, match=msg):
        check(setup)


def test_arquivo_alterado_depois_da_aprovacao(setup):
    setup[3].write_bytes(b"outro conteudo")
    with pytest.raises(AuthorizationError, match="não confere"):
        check(setup)


@pytest.mark.parametrize("target_file, msg", [
    (None, "--target-file"),
    ("release/outro.apk", "não encontrado"),
    ("../fora.apk", "fora da pasta do projeto"),
])
def test_bloqueios_do_arquivo(setup, target_file, msg):
    with pytest.raises(AuthorizationError, match=msg):
        check(setup, target_file=target_file)


def test_arquivo_sem_aprovacao(setup):
    (setup[0] / "outro.apk").write_bytes(b"x")
    with pytest.raises(AuthorizationError, match="fora das aprovações"):
        check(setup, target_file="outro.apk")
    setup[1]["explicit_approvals"] = []
    with pytest.raises(AuthorizationError, match="Sem aprovação explícita"):
        check(setup)


def test_tipo_de_alvo_conferido_pela_politica(setup):
    target, auth, _, _ = setup
    with pytest.raises(AuthorizationError, match="URL"):
        check_explicit_file("dast", target, "release/app.apk", auth, today=TODAY)
    with pytest.raises(AuthorizationError, match="arquivo"):
        check_explicit("mobile_reversing", target, "http://127.0.0.1", auth, today=TODAY)
    with pytest.raises(AuthorizationError, match="não executa"):
        check_explicit_file("exploitation", target, "release/app.apk", auth, today=TODAY)


def test_exige_autorizacao_inicial(setup):
    setup[1]["authorized"] = False
    with pytest.raises(AuthorizationError, match="autorização inicial"):
        check(setup)


def test_resolve_target_file(tmp_path):
    assert resolve_target_file(tmp_path, "a/b.apk") == (tmp_path / "a" / "b.apk").resolve()
    assert resolve_target_file(tmp_path, str(tmp_path / "c.ipa")) == (tmp_path / "c.ipa").resolve()
