"""Verificação de cabeçalhos (embutida) e ZAP passivo, com saídas reais do laboratório."""
import json
from pathlib import Path

import yaml

from conftest import load_raw_url
from fixtures.lab_server import SESSION_VALUE
from modules.web_security import zap_adapter as zap
from scripts import http_check
from scripts.normalize_results import dedupe, normalize

URL = "http://127.0.0.1:8099"


def test_cabecalhos_normaliza_para_schema():
    findings = normalize("http-headers", load_raw_url("http_headers_report.json", URL), URL)
    by = {f["tool"]["rule_id"]: f for f in findings}
    assert set(by) == {"plain_http", "csp", "clickjacking", "x_content_type_options", "referrer_policy",
                       "server_version", "cookie_secure", "cookie_httponly", "cookie_samesite"}
    assert by["plain_http"]["severity"] == "Informational"     # laboratório local sem TLS
    assert by["csp"]["severity"] == "Medium" and by["csp"]["cwe"] == ["CWE-693"]
    assert by["csp"]["category"] == "web_security"
    assert by["csp"]["location"]["endpoint"] == URL + "/"
    assert "session" in by["cookie_httponly"]["evidence"]       # nome do cookie, nunca o valor


def test_cabecalhos_bem_configurados_passam():
    headers = [("Strict-Transport-Security", "max-age=31536000"),
               ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'"),
               ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
               ("Server", "nginx"), ("Set-Cookie", f"sid={SESSION_VALUE}; Secure; HttpOnly; SameSite=Lax")]
    raw = http_check.evaluate("https://app.exemplo.com/", 200, headers)
    assert [c["id"] for c in raw["checks"] if not c["passed"]] == []
    assert SESSION_VALUE not in json.dumps(raw)
    assert raw["cookies"] == [{"name": "sid", "attributes": ["httponly", "samesite", "secure"]}]


def test_site_externo_sem_https_e_medium():
    raw = http_check.evaluate("http://exemplo.com/", 200, [])
    findings = normalize("http-headers", raw, "http://exemplo.com/")
    plain = next(f for f in findings if f["tool"]["rule_id"] == "plain_http")
    assert plain["severity"] == "Medium"


def test_http_check_real_contra_o_laboratorio(lab_url, tmp_path):
    out = tmp_path / "hh.json"
    assert http_check.main([lab_url + "/", "--output", str(out)]) == 0
    raw = json.loads(out.read_text(encoding="utf-8"))
    failed = {c["id"] for c in raw["checks"] if not c["passed"]}
    assert {"csp", "clickjacking", "cookie_httponly", "server_version"} <= failed
    assert SESSION_VALUE not in out.read_text(encoding="utf-8")
    assert "Set-Cookie" not in raw["headers"]


def test_http_check_alvo_fora_do_ar(tmp_path):
    assert http_check.main(["http://127.0.0.1:1/", "--output", str(tmp_path / "x.json")]) == 2
    assert not (tmp_path / "x.json").exists()


def test_zap_normaliza_para_schema():
    findings = normalize("zap", load_raw_url("zap_report.json", URL), URL)
    assert len(findings) == 8
    by = {f["tool"]["rule_id"]: f for f in findings}
    csp = by["10038-1"]
    assert csp["title"] == "Content-Security-Policy (CSP) ausente"     # título comum do Athos
    assert csp["severity"] == "Medium" and csp["cwe"] == ["CWE-693"]
    assert csp["id"].startswith("ATH-ZAP-")
    csrf = by["10202"]
    assert csrf["title"] == "Absence of Anti-CSRF Tokens"
    assert csrf["location"]["endpoint"].endswith("/login")
    assert "<p>" not in csrf["impact"]                                   # HTML removido
    assert by["10112"]["severity"] == "Informational"


def test_zap_e_cabecalhos_unificam_a_mesma_falha():
    a = normalize("zap", load_raw_url("zap_report.json", URL), URL)
    b = normalize("http-headers", load_raw_url("http_headers_report.json", URL), URL)
    merged = dedupe(a + b)
    # CSP, clickjacking, X-Content-Type-Options, versão do Server, HttpOnly e SameSite aparecem nos dois
    assert len(merged) == len(a) + len(b) - 6


def test_zap_ignora_falso_positivo_marcado():
    raw = load_raw_url("zap_report.json", URL)
    raw["site"][0]["alerts"][0]["confidence"] = "0"
    assert len(normalize("zap", raw, URL)) == 7


def test_zap_sanitize_remove_evidencias():
    raw = load_raw_url("zap_report.json", URL)
    assert any("evidence" in i for a in raw["site"][0]["alerts"] for i in a["instances"])
    clean = zap.sanitize_raw(raw)
    for alert in clean["site"][0]["alerts"]:
        for inst in alert["instances"]:
            assert set(inst) & {"evidence", "otherinfo", "attack"} == set()
            assert inst["uri"]


def test_zap_plano_passivo_e_restrito_a_url(tmp_path):
    raw_path = tmp_path / "zap.json"
    cmd = zap.build_command("/opt/zap/zap.sh", "http://127.0.0.1:3000/app", raw_path, {})
    assert cmd[:4] == ["/opt/zap/zap.sh", "-cmd", "-silent", "-autorun"]
    plan = yaml.safe_load(Path(cmd[-1]).read_text(encoding="utf-8"))
    jobs = [j["type"] for j in plan["jobs"]]
    assert jobs == ["passiveScan-config", "spider", "passiveScan-wait", "report"]
    assert "activeScan" not in jobs
    spider = plan["jobs"][1]["parameters"]
    assert spider["processForm"] is False and spider["postForm"] is False   # não envia formulários
    assert plan["env"]["contexts"][0]["includePaths"] == [r"http://127\.0\.0\.1:3000/app.*"]
    report = plan["jobs"][-1]["parameters"]
    assert Path(report["reportDir"]) / report["reportFile"] == raw_path


def test_zap_no_windows_chama_o_jar(tmp_path):
    (tmp_path / "zap-2.17.1.jar").write_text("")
    (tmp_path / "zap.bat").write_text("")
    cmd = zap.build_command(str(tmp_path / "zap.bat"), "http://127.0.0.1:3000", tmp_path / "z.json", {})
    assert cmd[1:4] == ["-Xmx512m", "-jar", str(tmp_path / "zap-2.17.1.jar")]
    assert "-autorun" in cmd
