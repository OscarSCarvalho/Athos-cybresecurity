from datetime import date

import pytest

from scripts.authorization import AuthorizationError, check_operation, load_authorization


def test_operacao_automatica_dispensa_autorizacao(tmp_path):
    check_operation("detect_stack", tmp_path, None)


def test_autorizacao_valida(vulnerable_app, valid_auth):
    check_operation("sast", vulnerable_app, valid_auth)
    check_operation("secrets_scan", vulnerable_app / "app.py", valid_auth)


@pytest.mark.parametrize("change, msg", [
    ({"authorized": False}, "autorização inicial"),
    ({"approved_by": ""}, "responsável"),
    ({"operations": ["secrets_scan"]}, "escopo"),
    ({"project": {"target_path": ""}}, "pasta-alvo"),
    ({"expires_at": "2026-01-01"}, "expirada"),
])
def test_bloqueios(vulnerable_app, valid_auth, change, msg):
    auth = {**valid_auth, **change}
    with pytest.raises(AuthorizationError, match=msg):
        check_operation("sast", vulnerable_app, auth, today=date(2026, 12, 20))


def test_alvo_fora_da_pasta_autorizada(tmp_path, valid_auth):
    outra = tmp_path / "outra"
    outra.mkdir()
    with pytest.raises(AuthorizationError, match="fora da pasta"):
        check_operation("sast", outra, valid_auth)


@pytest.mark.parametrize("op", ["dast", "api_testing", "mobile_reversing", "exploitation",
                                "modify_code", "apply_infra_changes"])
def test_operacoes_sensiveis_nunca_rodam_automaticamente(vulnerable_app, valid_auth, op):
    auth = {**valid_auth, "operations": [op]}
    with pytest.raises(AuthorizationError, match="não pode ser executada automaticamente"):
        check_operation(op, vulnerable_app, auth)


def test_operacao_desconhecida(vulnerable_app, valid_auth):
    with pytest.raises(AuthorizationError, match="desconhecida"):
        check_operation("rm_rf", vulnerable_app, valid_auth)


@pytest.mark.parametrize("content", ['target_path: "C:\\Users\\x"\n', "- só uma lista\n"])
def test_arquivo_de_autorizacao_invalido_bloqueia_sem_traceback(tmp_path, content):
    path = tmp_path / "auth.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(AuthorizationError, match="inválido"):
        load_authorization(path)
