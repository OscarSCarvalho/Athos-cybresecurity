from conftest import PROJECTS
from scripts.detect_stack import detect_stack, recommend_tools


def test_detecta_node_react_docker():
    stack = detect_stack(PROJECTS / "node_react_docker")
    assert {"javascript", "typescript"} <= set(stack["languages"])
    assert {"react", "express", "web_frontend"} <= set(stack["frameworks"])
    assert "postgresql" in stack["databases"]
    assert {"docker", "docker_compose", "terraform", "kubernetes"} <= set(stack["infrastructure"])
    assert "aws" in stack["cloud"]
    assert {"api", "openapi"} <= set(stack["api"])


def test_ignora_node_modules():
    stack = detect_stack(PROJECTS / "node_react_docker")
    assert "python" not in stack["languages"]


def test_detecta_python_flask():
    stack = detect_stack(PROJECTS / "vulnerable_python_app")
    assert stack["languages"] == {"python": 1}
    assert stack["frameworks"] == ["flask"]
    assert stack["databases"] == ["postgresql"]
    assert stack["evidence"]["flask"] == ["requirements.txt"]


def test_nome_de_pacote_exato(tmp_path):
    (tmp_path / "requirements.txt").write_text("django-redis==5.0\npsycopg2==2.9\n")
    stack = detect_stack(tmp_path)
    assert "redis" not in stack["databases"]
    assert "django" not in stack["frameworks"]
    assert "postgresql" in stack["databases"]


def test_mobile(tmp_path):
    (tmp_path / "AndroidManifest.xml").write_text("<manifest/>")
    (tmp_path / "app.ipa").write_bytes(b"PK")
    stack = detect_stack(tmp_path)
    assert {"android", "ios", "ios_package"} <= set(stack["mobile"])


def test_limite_de_arquivos(tmp_path):
    for i in range(5):
        (tmp_path / f"f{i}.py").write_text("x = 1")
    stack = detect_stack(tmp_path, {"scan": {"exclude_dirs": [], "max_files": 3}})
    assert stack["truncated"] is True
    assert stack["files_scanned"] == 3


def test_projeto_vazio_recomenda_so_gitleaks():
    stack = detect_stack(PROJECTS / "empty_project")
    tools = [r["tool"] for r in recommend_tools(stack)]
    assert tools == ["gitleaks"]


def test_recomendacao_seleciona_por_tecnologia():
    stack = detect_stack(PROJECTS / "node_react_docker")
    recs = {r["tool"]: r for r in recommend_tools(stack)}
    assert {"gitleaks", "semgrep", "trivy", "checkov", "zap"} <= set(recs)
    assert "mobsf" not in recs
    assert recs["zap"]["approval"] == "explicit"
    assert recs["semgrep"]["implemented"] is True


def test_manifesto_de_dependencias_aciona_sca(tmp_path):
    """Só um requirements.txt (sem .py) já basta para recomendar OSV-Scanner e Trivy."""
    (tmp_path / "requirements.txt").write_text("pyyaml==5.3\n")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "go.mod").write_text("module x\n")
    stack = detect_stack(tmp_path)
    assert stack["dependencies"] == ["dependency_manifest"]
    assert stack["evidence"]["dependency_manifest"] == ["requirements.txt", "sub/go.mod"]
    tools = {r["tool"] for r in recommend_tools(stack)}
    assert {"osv-scanner", "trivy"} <= tools
    assert "osv-scanner" not in {r["tool"] for r in recommend_tools(detect_stack(PROJECTS / "empty_project"))}
