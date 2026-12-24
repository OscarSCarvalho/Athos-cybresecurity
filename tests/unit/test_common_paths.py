"""Detecção de arquivos de teste/exemplo (contexto dos achados)."""
import pytest

from scripts.common import is_test_path


@pytest.mark.parametrize("path", ["test/api/a.ts", "tests/test_x.py", "frontend/src/app/x.spec.ts", "src/a.test.js",
                                  "pkg/foo_test.go", "spec/models/user_spec.rb", "fixtures/a.json",
                                  "examples/demo.tf", "cypress/e2e/login.cy.ts", r"C:\x\fixtures\a.json"])
def test_e_teste(path):
    assert is_test_path(path)


@pytest.mark.parametrize("path", ["app.py", "routes/login.ts", "src/latest/a.ts", "testing/a.py", "contest.py",
                                  "lib/testable.ts", "", None])
def test_nao_e_teste(path):
    assert not is_test_path(path)
