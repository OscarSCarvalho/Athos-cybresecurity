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


@pytest.fixture
def lab_url():
    """Servidor de laboratório inseguro em 127.0.0.1 (porta livre), só durante o teste."""
    from fixtures.lab_server import start

    server, url = start()
    yield url
    server.shutdown()
    server.server_close()


def load_raw_url(name: str, url: str):
    """Saída bruta real gravada contra o laboratório em http://127.0.0.1:8099, trocada para `url`."""
    text = (FIXTURES / "raw" / name).read_text(encoding="utf-8")
    return json.loads(text.replace("http://127.0.0.1:8099", url.rstrip("/")))


@pytest.fixture
def web_auth(tmp_path, lab_url):
    """Projeto autorizado + aprovações explícitas de uso único para o laboratório."""
    project = tmp_path / "webapp"
    project.mkdir()
    (project / "index.html").write_text("<html></html>", encoding="utf-8")
    approval = {"target_url": lab_url, "approved_by": "Responsável de Teste",
                "approved_at": "2026-12-23", "expires_at": "2099-12-31"}
    auth = {"authorized": True, "project": {"name": "webapp", "target_path": str(project)},
            "approved_by": "Responsável de Teste", "approved_at": "2026-12-23",
            "environment": "laboratorio", "operations": ["secrets_scan"],
            "explicit_approvals": [{"operation": "dast", **approval},
                                   {"operation": "api_testing", "openapi": f"{lab_url}/openapi.json",
                                    **approval}]}
    return project, auth


ANDROID_LAB = PROJECTS / "vulnerable_android_app"
IOS_LAB = PROJECTS / "vulnerable_ios_app"
LAB_SECRET = "athos-lab-chave-falsa-0001"   # valor falso do strings.xml do laboratório Android


@pytest.fixture
def mobile_project(tmp_path):
    """Cópia do app Android de laboratório + um pacote APK (conteúdo falso) + autorização de teste."""
    import shutil

    from scripts.authorization import file_sha256

    project = tmp_path / "androidlab"
    shutil.copytree(ANDROID_LAB, project)
    (project / "release").mkdir()
    apk = project / "release" / "lab-athos.apk"
    apk.write_bytes(b"PK\x03\x04 pacote falso de teste")
    auth = {"authorized": True, "project": {"name": "androidlab", "target_path": str(project)},
            "approved_by": "Responsável de Teste", "approved_at": "2026-12-23",
            "environment": "laboratorio", "operations": ["sast", "secrets_scan", "dependency_scan"],
            "explicit_approvals": [{"operation": "mobile_reversing", "target_file": "release/lab-athos.apk",
                                    "sha256": file_sha256(apk), "approved_by": "Responsável de Teste",
                                    "approved_at": "2026-12-23", "expires_at": "2099-12-31"}]}
    return project, auth


INFRA_LAB = PROJECTS / "vulnerable_infra"
INFRA_SECRETS = ("lab-senha-falsa-0001", "lab-senha-falsa-0002", "lab-senha-falsa-0003")


@pytest.fixture
def infra_project(tmp_path):
    """Cópia da infraestrutura de laboratório + autorização de teste (iac_scan)."""
    import shutil

    project = tmp_path / "infralab"
    shutil.copytree(INFRA_LAB, project)
    auth = {"authorized": True, "project": {"name": "infralab", "target_path": str(project)},
            "approved_by": "Responsável de Teste", "approved_at": "2026-12-23",
            "environment": "laboratorio", "operations": ["iac_scan", "secrets_scan"]}
    return project, auth
