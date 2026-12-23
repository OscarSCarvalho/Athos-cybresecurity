import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FIXTURES = ROOT / "tests" / "fixtures"
PROJECTS = FIXTURES / "projects"


def load_raw(name: str, target: Path):
    """Carrega uma saída bruta real de ferramenta, trocando __TARGET__ pela pasta do teste."""
    text = (FIXTURES / "raw" / name).read_text(encoding="utf-8")
    return json.loads(text.replace("__TARGET__", target.as_posix()))


@pytest.fixture
def vulnerable_app(tmp_path) -> Path:
    """Cópia do app vulnerável fora de tests/ (o Semgrep ignora pastas tests/ por padrão)."""
    import shutil

    dest = tmp_path / "vapp"
    shutil.copytree(PROJECTS / "vulnerable_python_app", dest)
    return dest


@pytest.fixture
def valid_auth(vulnerable_app):
    return {
        "authorized": True,
        "project": {"name": "vapp", "target_path": str(vulnerable_app)},
        "approved_by": "Responsável de Teste",
        "approved_at": "2026-12-20",
        "expires_at": "",
        "environment": "local",
        "operations": ["sast", "secrets_scan", "dependency_scan"],
    }
