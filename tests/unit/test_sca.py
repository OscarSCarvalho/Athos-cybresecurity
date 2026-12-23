"""Adaptadores de dependências (OSV-Scanner e Trivy) com saídas reais gravadas como fixtures.

As fixtures vieram de uma execução real (OSV-Scanner 2.8.1 e Trivy 0.77.0, 2026-12-23) num
projeto com lodash 4.17.15 e pyyaml 5.3; textos longos foram encurtados.
"""
import json
from pathlib import Path

from conftest import load_raw
from modules.dependency_security import osv_scanner_adapter as osv
from modules.dependency_security import trivy_adapter as trivy
from modules.dependency_security.sca import best_fix, cvss_version, pick_vuln_id, purl_type
from scripts.normalize_results import dedupe, normalize


def _by_cve(findings):
    return {f["cve"] or f["tool"]["rule_id"]: f for f in findings}


def test_osv_normaliza_para_schema(tmp_path):
    findings = normalize("osv-scanner", load_raw("osv_scanner_report.json", tmp_path), tmp_path)
    assert len(findings) == 7          # um achado por grupo de aliases (CVE + GHSA + PYSEC)
    by = _by_cve(findings)
    pyyaml = by["CVE-2020-1747"]
    assert pyyaml["id"].startswith("ATH-OSV-")
    assert pyyaml["category"] == "dependency_security"
    assert pyyaml["severity"] == "Critical"          # max_severity 9.8
    assert pyyaml["file"] == "requirements.txt"
    assert "5.3.1" in pyyaml["recommendation"]       # menor versão corrigida acima da instalada
    assert pyyaml["cwe"] == ["CWE-20"]
    assert pyyaml["verification"] == "detected"
    assert "GHSA-6757-jp84-gxfx" in pyyaml["evidence"]
    assert by["CVE-2020-28500"]["severity"] == "Medium"
    assert by["CVE-2020-28500"]["file"] == "package-lock.json"


def test_osv_cvss_so_quando_a_versao_e_inequivoca(tmp_path):
    by = _by_cve(normalize("osv-scanner", load_raw("osv_scanner_report.json", tmp_path), tmp_path))
    assert by["CVE-2020-28500"]["cvss"] == {
        "score": 5.3, "version": "3.1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}
    # Fontes com CVSS 3 e 4: a nota máxima vai para a evidência, sem inventar a versão
    assert by["CVE-2020-1747"]["cvss"] is None
    assert "9.8" in by["CVE-2020-1747"]["evidence"]


def test_trivy_normaliza_para_schema(tmp_path):
    findings = normalize("trivy", load_raw("trivy_report.json", tmp_path), tmp_path)
    assert len(findings) == 8
    by = _by_cve(findings)
    assert by["CVE-2020-1747"]["severity"] == "Critical"
    assert by["CVE-2020-1747"]["cvss"]["version"] == "4.0"
    assert by["CVE-2020-8203"]["cvss"]["score"] == 7.4
    sem_cve = by["NSWG-ECO-516"]
    assert sem_cve["cve"] is None
    assert "4.17.19 ou superior" in sem_cve["recommendation"]   # ">=4.17.19" limpo
    assert ">=" not in sem_cve["recommendation"]


def test_osv_e_trivy_unificam_a_mesma_vulnerabilidade(tmp_path):
    a = normalize("osv-scanner", load_raw("osv_scanner_report.json", tmp_path), tmp_path)
    b = normalize("trivy", load_raw("trivy_report.json", tmp_path), tmp_path)
    merged = dedupe(a + b)
    # 7 do OSV + 1 que só o Trivy achou (NSWG-ECO-516); versão "5.3.0" x "5.3" não atrapalha
    assert len(merged) == 8
    assert {f["tool"]["name"] for f in merged} == {"osv-scanner", "trivy"}


def test_saidas_vazias(tmp_path):
    assert normalize("osv-scanner", None, tmp_path) == []
    assert normalize("osv-scanner", {"results": []}, tmp_path) == []
    assert normalize("trivy", None, tmp_path) == []
    assert normalize("trivy", {"Results": None}, tmp_path) == []
    assert normalize("trivy", {"Results": [{"Target": "go.mod"}]}, tmp_path) == []


def test_comandos_sem_shell_e_com_saida_no_arquivo_pedido(tmp_path):
    raw = tmp_path / "raw.json"
    cmd = osv.build_command("osv-scanner", tmp_path, raw, {})
    assert cmd[:3] == ["osv-scanner", "scan", "source"]
    assert cmd[cmd.index("--output-file") + 1] == str(raw)
    assert cmd[-1] == str(tmp_path)
    assert 128 in osv.OK_EXIT_CODES          # "nenhum manifesto" não é falha
    cmd = trivy.build_command("trivy", tmp_path, raw, {})
    assert cmd[:4] == ["trivy", "fs", "--scanners", "vuln"]
    assert cmd[cmd.index("--output") + 1] == str(raw)


def test_auxiliares():
    assert pick_vuln_id(["GHSA-b", "PYSEC-1", "CVE-2020-1747"]) == ("CVE-2020-1747", "CVE-2020-1747")
    assert pick_vuln_id(["PYSEC-1", "GHSA-b", "GHSA-a"]) == ("GHSA-a", None)
    assert pick_vuln_id([]) == ("UNKNOWN", None)
    assert purl_type("pkg:pypi/pyyaml@5.3", "PyPI") == "pypi"
    assert purl_type(None, "pip") == "pypi"
    assert cvss_version("CVSS:3.0/AV:N") == "3.0"
    assert cvss_version("AV:N/AC:M/Au:N") is None      # CVSS 2 não é usado
    assert best_fix("4.17.15", ["4.17.21", "4.17.19", "3.0.0"]) == "4.17.19"
    assert best_fix("2.0", ["1.5"]) is None


def test_textos_passam_pela_mascara(tmp_path):
    raw = load_raw("trivy_report.json", tmp_path)
    raw["Results"][0]["Vulnerabilities"][0]["Title"] = "token=Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG"
    findings = normalize("trivy", raw, Path(tmp_path))
    assert "Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG" not in json.dumps(findings)
