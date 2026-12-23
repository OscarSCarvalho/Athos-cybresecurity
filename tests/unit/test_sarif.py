import json

from conftest import load_raw
from scripts import export_sarif
from scripts.normalize_results import normalize, summarize

SECRET = "Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG"


def _audit(target):
    findings = normalize("semgrep", load_raw("semgrep_report.json", target), target)
    findings += normalize("osv-scanner", load_raw("osv_scanner_report.json", target), target)
    return {"audit_id": "teste", "engine_version": "0.2.0", "target": str(target),
            "created_at": "2026-12-23T00:00:00+00:00",
            "authorization": {"approved_by": "Fulano", "operations": ["sast", "dependency_scan"]},
            "stack": {}, "findings": findings, "summary": summarize(findings),
            "tool_results": [
                {"tool": "semgrep", "version": "1.190.0", "operation": "sast", "status": "success"},
                {"tool": "gitleaks", "version": "8.30.1", "operation": "secrets_scan", "status": "success"},
                {"tool": "trivy", "version": None, "operation": "dependency_scan", "status": "not_installed"},
            ]}


def test_sarif_estrutura(vulnerable_app):
    sarif = export_sarif.to_sarif(_audit(vulnerable_app))
    assert sarif["version"] == "2.1.0"
    runs = {r["tool"]["driver"]["name"]: r for r in sarif["runs"]}
    # gitleaks rodou sem achados: aparece com lista vazia; trivy não rodou: não aparece
    assert set(runs) == {"semgrep", "gitleaks", "osv-scanner"}
    assert runs["gitleaks"]["results"] == []
    assert runs["semgrep"]["tool"]["driver"]["version"] == "1.190.0"

    sg = runs["semgrep"]["results"][0]
    region = sg["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] >= 1
    assert sg["partialFingerprints"]["athosFingerprint/v1"]
    assert sg["properties"]["athos_id"].startswith("ATH-SG-")

    dep = runs["osv-scanner"]["results"][0]
    assert "region" not in dep["locations"][0]["physicalLocation"]   # SCA não tem linha
    assert dep["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] in (
        "package-lock.json", "requirements.txt")
    levels = {r["properties"]["severity"]: r["level"] for r in runs["osv-scanner"]["results"]}
    assert levels["Critical"] == "error" and levels["Medium"] == "warning"


def test_sarif_regras_unicas_e_com_nota_de_severidade(vulnerable_app):
    sarif = export_sarif.to_sarif(_audit(vulnerable_app))
    for run in sarif["runs"]:
        ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        assert len(ids) == len(set(ids))
        assert {res["ruleId"] for res in run["results"]} <= set(ids)
        for rule in run["tool"]["driver"]["rules"]:
            assert 0 <= float(rule["properties"]["security-severity"]) <= 10


def test_sarif_mascara_segredos(vulnerable_app):
    audit = _audit(vulnerable_app)
    audit["findings"][0]["evidence"] = f"api_key={SECRET}"
    assert SECRET not in json.dumps(export_sarif.to_sarif(audit))


def test_sarif_cli(vulnerable_app, tmp_path):
    src = tmp_path / "findings.json"
    src.write_text(json.dumps(_audit(vulnerable_app)), encoding="utf-8")
    assert export_sarif.main([str(src)]) == 0
    assert json.loads((tmp_path / "findings.sarif").read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_sarif_achados_web_usam_url_ou_operacao():
    from conftest import load_raw_url

    url = "http://127.0.0.1:8099"
    findings = normalize("http-headers", load_raw_url("http_headers_report.json", url), url)
    findings += normalize("schemathesis", load_raw_url("schemathesis_report.json", url), url)
    audit = {"audit_id": "web", "target": "/tmp/proj", "tool_results": [], "findings": findings}
    runs = {r["tool"]["driver"]["name"]: r for r in export_sarif.to_sarif(audit)["runs"]}
    hh = runs["http-headers"]["results"][0]["locations"][0]
    assert hh["physicalLocation"]["artifactLocation"]["uri"].startswith(url)
    st = runs["schemathesis"]["results"][0]["locations"][0]
    assert st["logicalLocations"][0]["fullyQualifiedName"].startswith("GET /api/items")
