"""Adaptador Schemathesis com saída real (4.36.5) contra o laboratório, modo só leitura."""
from conftest import load_raw_url
from modules.api_security import schemathesis_adapter as st
from scripts.normalize_results import normalize

URL = "http://127.0.0.1:8099"
RUNTIME = {"runtime": {"openapi": f"{URL}/openapi.json", "approval": {}}}


def test_normaliza_para_schema():
    findings = normalize("schemathesis", load_raw_url("schemathesis_report.json", URL), URL)
    by = {f["tool"]["rule_id"]: f for f in findings}
    assert set(by) == {"ST101", "ST103"}
    server_error = by["ST101"]
    assert server_error["category"] == "api_security"
    assert server_error["severity"] == "Medium" and server_error["cwe"] == ["CWE-754"]
    assert server_error["location"]["endpoint"] == "GET /api/items/{item_id}"
    assert "API8:2023" in server_error["owasp"][0]
    assert by["ST103"]["severity"] == "Informational"       # conformidade, não segurança


def test_falhas_de_autenticacao_sao_high():
    raw = {"failures": [{"code": "ST401", "title": "Authentication not enforced", "type": "IgnoredAuth",
                         "severity": "high", "count": 2, "operations": ["GET /a", "GET /b"]}]}
    findings = normalize("schemathesis", raw, URL)
    assert [f["severity"] for f in findings] == ["High", "High"]
    assert findings[0]["cwe"] == ["CWE-306"]
    assert findings[0]["fingerprint"] != findings[1]["fingerprint"]


def test_comando_padrao_so_leitura(tmp_path):
    cmd = st.build_command("st", URL, tmp_path / "st.json", RUNTIME)
    assert cmd[0] == "st" and cmd[3:5] == ["run", f"{URL}/openapi.json"]
    config = tmp_path / "schemathesis.toml"
    assert cmd[1:3] == ["--config-file", str(config)]
    assert "enabled = false" in config.read_text(encoding="utf-8")       # sem cache .schemathesis/
    assert cmd[cmd.index("--url") + 1] == URL
    assert cmd[cmd.index("--phases") + 1] == "examples,fuzzing"      # sem "coverage" (envia TRACE etc.)
    assert cmd[cmd.index("--exclude-checks") + 1] == "unsupported_method"
    methods = [cmd[i + 1] for i, part in enumerate(cmd) if part == "--include-method"]
    assert methods == ["GET", "HEAD"]
    assert cmd[cmd.index("--report-json-path") + 1] == str(tmp_path / "st.json")


def test_metodos_de_escrita_so_com_permissao(tmp_path):
    settings = {"runtime": {"openapi": "api.yaml", "approval": {"allow_write_methods": True}}}
    cmd = st.build_command("st", URL, tmp_path / "st.json", settings)
    assert "--include-method" not in cmd and "--phases" not in cmd


def test_sanitize_remove_comando():
    raw = load_raw_url("schemathesis_report.json", URL)
    assert "command" in raw
    assert "command" not in st.sanitize_raw(raw)


def test_saida_vazia():
    assert normalize("schemathesis", None, URL) == []
    assert normalize("schemathesis", {"failures": []}, URL) == []
