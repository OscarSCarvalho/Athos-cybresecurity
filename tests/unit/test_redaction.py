import pytest

from scripts.common import redact


@pytest.mark.parametrize("text", [
    'api_key = "Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG"',
    "password: hunter2hunter2",
    "AKIAABCDEFGHIJKLMNOP",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
    "token Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eGaaaaaaaa",
])
def test_mascara_segredos(text):
    out = redact(text)
    for secret in ["Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG", "hunter2hunter2", "AKIAABCDEFGHIJKLMNOP",
                   "dozjgNryP4J3jVmNHl0w5N", "MIIEowIBAAKCAQEA"]:
        assert secret not in out


@pytest.mark.parametrize("text", [
    "/home/usuario/projetos/minha-aplicacao-com-nome-bem-comprido/app.py",
    "python.lang.security.audit.dangerous-subprocess-use-audit",
    "Uso de eval() com dados do usuário.",
])
def test_preserva_texto_comum(text):
    assert redact(text) == text


def test_vazio():
    assert redact(None) == ""
