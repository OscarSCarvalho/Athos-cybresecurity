"""Fluxo mobile: verificação embutida (sast) + MobSF com aprovação explícita de uso único por arquivo."""
import functools
import json
import shutil
import sys
from pathlib import Path

import pytest
import yaml

from conftest import LAB_SECRET, load_raw
from fixtures.build_lab_apk import LabBuildUnavailable, build_lab_apk
from scripts import run_audit as ra
from scripts.authorization import AuthorizationError, file_sha256
from scripts.check_tools import check_tool
from scripts.common import load_config


@pytest.fixture
def tools_installed(monkeypatch):
    def fake_check(name, cfg, env=None):
        path = sys.executable if cfg.get("builtin") else f"/usr/bin/{name}"
        return {"tool": name, "installed": True, "path": path, "version": "test",
                "implemented": True, "install_hint": None}
    monkeypatch.setattr(ra, "check_tool", fake_check)


def mobile_runner(calls):
    """Verificação embutida: execução REAL. MobSF: saída real gravada, com dados sensíveis injetados
    (o engine precisa limpá-los antes de gravar a saída bruta)."""
    def runner(cmd, timeout):
        calls.append((cmd, timeout))
        if any("mobile_check.py" in part for part in cmd):
            return ra.default_runner(cmd, timeout)
        if any("mobsf_scan.py" in part for part in cmd):
            raw = load_raw("mobsf_android_report.json", Path("."))
            raw.update({"secrets": [f'"api_key" : "{LAB_SECRET}"'],
                        "strings": {"strings_apk_res": [f'"api_key" : "{LAB_SECRET}"']}})
            Path(cmd[cmd.index("--output") + 1]).write_text(json.dumps(raw), encoding="utf-8")
        return 0, ""
    return runner


def _write_auth(tmp_path, auth) -> Path:
    path = tmp_path / "auth.yaml"
    path.write_text(yaml.safe_dump(auth, allow_unicode=True), encoding="utf-8")
    return path


def _no_secret(out: Path):
    for file in out.rglob("*"):
        if file.is_file():
            assert LAB_SECRET not in file.read_text(encoding="utf-8"), file


def test_auditoria_mobile_completa(mobile_project, tools_installed, tmp_path):
    project, auth = mobile_project
    auth_path = _write_auth(tmp_path, auth)
    calls = []
    out = ra.run_audit(project, auth, operations=["sast", "mobile_reversing"], output_dir=tmp_path / "rep",
                       runner=mobile_runner(calls), auth_path=auth_path, target_file="release/lab-athos.apk")
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert {r["tool"]: r["status"] for r in audit["tool_results"]} == {
        "semgrep": "success", "mobile-config": "success", "mobsf": "success"}
    # 9 da verificação embutida + 21 do MobSF - 9 iguais (unificados)
    assert audit["summary"]["total"] == 21
    assert audit["target_file"] == "release/lab-athos.apk" and audit["target_url"] is None
    explicit = audit["authorization"]["explicit"]
    assert explicit[0]["operation"] == "mobile_reversing" and explicit[0]["sha256"] == auth["explicit_approvals"][0]["sha256"]
    mobsf_result = next(r for r in audit["tool_results"] if r["tool"] == "mobsf")
    assert mobsf_result["version"] == "4.7.2"                                 # lida do relatório
    mobsf_call = next((c, t) for c, t in calls if any("mobsf_scan.py" in p for p in c))
    assert mobsf_call[1] == ra.get_adapter("mobsf").timeout(load_config("settings"))
    assert str((project / "release" / "lab-athos.apk").resolve()) in mobsf_call[0]
    debug = next(f for f in audit["findings"] if f["tool"]["rule_id"] == "android_debuggable")
    assert debug["file"] == "app/src/main/AndroidManifest.xml"               # o código-fonte vem primeiro
    assert any("MobSF fez só análise estática" in item for item in audit["limitations"])
    assert not any("Nenhum pacote mobile" in item for item in audit["limitations"])

    saved = yaml.safe_load(auth_path.read_text(encoding="utf-8"))
    assert saved["explicit_approvals"][0]["used_at"]                          # uso único gravado
    log = [json.loads(line) for line in (out / "audit-log.jsonl").read_text(encoding="utf-8").splitlines()]
    used = next(e for e in log if e["event"] == "explicit_approval_used")
    assert used["target_file"] == "release/lab-athos.apk" and "target_url" not in used
    assert "| Pacote mobile analisado | release/lab-athos.apk |" in (out / "report.md").read_text(encoding="utf-8")
    raw = json.loads((out / "raw" / "mobsf.json").read_text(encoding="utf-8"))
    assert "strings" not in raw and raw["secrets"] == ['"api_key" : "[OCULTADO]"']
    _no_secret(out)

    with pytest.raises(AuthorizationError, match="já usada"):                 # segunda execução
        ra.run_audit(project, saved, operations=["mobile_reversing"], output_dir=tmp_path / "rep2",
                     runner=mobile_runner([]), auth_path=auth_path, target_file="release/lab-athos.apk")


def test_mobsf_nunca_roda_por_padrao(mobile_project, tools_installed, tmp_path):
    project, auth = mobile_project
    calls = []
    out = ra.run_audit(project, auth, output_dir=tmp_path, runner=mobile_runner(calls),
                       target_file="release/lab-athos.apk")
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert "mobsf" not in [r["tool"] for r in audit["tool_results"]]
    assert audit["summary"]["total"] == 9 and audit["target_file"] is None
    assert any("Nenhum pacote mobile" in item for item in audit["limitations"])
    assert not any(a.get("used_at") for a in auth["explicit_approvals"])


@pytest.mark.parametrize("target_file, change, msg", [
    (None, {}, "--target-file"),
    ("release/lab-athos.apk", {"sha256": "0" * 64}, "não confere"),
    ("release/outro.apk", {}, "não encontrado"),
])
def test_bloqueios_nao_executam_nada(mobile_project, tools_installed, tmp_path, target_file, change, msg):
    project, auth = mobile_project
    auth["explicit_approvals"][0].update(change)
    calls = []
    with pytest.raises(AuthorizationError, match=msg):
        ra.run_audit(project, auth, operations=["mobile_reversing"], output_dir=tmp_path / "rep",
                     runner=lambda c, t: calls.append(c) or (0, ""), target_file=target_file)
    assert calls == [] and not (tmp_path / "rep").exists()
    assert not any(a.get("used_at") for a in auth["explicit_approvals"])


def test_plano_mostra_pacotes_com_sha256(mobile_project):
    project, _ = mobile_project
    plan = ra.build_plan(project)
    assert plan["explicit_operations"] == ["mobile_reversing"]
    apk = project / "release" / "lab-athos.apk"
    assert plan["mobile_packages"] == [{"file": "release/lab-athos.apk", "sha256": file_sha256(apk)}]
    text = ra.format_plan(plan)
    assert "mobile_reversing" in text and file_sha256(apk) in text
    assert "Testes dinâmicos" not in text                                    # mobile não é DAST


def test_cli_com_target_file(mobile_project, tools_installed, tmp_path, monkeypatch, capsys):
    project, auth = mobile_project
    monkeypatch.setattr(ra, "run_audit", functools.partial(ra.run_audit, runner=mobile_runner([])))
    auth_path = _write_auth(tmp_path, auth)
    args = ["run", str(project), "--operations", "mobile_reversing", "--target-file", "release/lab-athos.apk",
            "--authorization", str(auth_path), "--output-dir", str(tmp_path / "rep")]
    assert ra.main(args) == 0
    assert "mobsf: success" in capsys.readouterr().out
    assert ra.main(args) == 2                                                  # aprovação já usada
    assert "já usada" in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# Execução real: APK de laboratório compilado na hora + MobSF no Docker (pula se faltar algo)
# --------------------------------------------------------------------------- #
def _mobsf_ready():
    return check_tool("mobsf", load_config("tools")["tools"]["mobsf"])["installed"]


@pytest.mark.skipif(not _mobsf_ready(), reason="Docker parado ou imagem do MobSF ausente")
def test_mobsf_real_com_apk_de_laboratorio(mobile_project, tmp_path):
    import subprocess

    project, auth = mobile_project
    try:
        apk = build_lab_apk(tmp_path / "build")
    except LabBuildUnavailable as exc:
        pytest.skip(f"Não foi possível compilar o APK de laboratório: {exc}")
    shutil.copy(apk, project / "release" / "lab-athos.apk")
    auth["explicit_approvals"][0]["sha256"] = file_sha256(project / "release" / "lab-athos.apk")
    out = ra.run_audit(project, auth, operations=["mobile_reversing"], output_dir=tmp_path / "rep",
                       target_file="release/lab-athos.apk")
    audit = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert audit["tool_results"][0]["status"] == "success", audit["tool_results"][0]["error"]
    rules = {f["tool"]["rule_id"] for f in audit["findings"]}
    assert {"app_is_debuggable", "clear_text_traffic", "android_aes_ecb", "possible_secrets"} <= rules
    _no_secret(out)
    left = subprocess.run(["docker", "ps", "-aq", "--filter", "label=athos=mobsf"], capture_output=True, text=True)
    assert left.stdout.strip() == ""                                           # container removido
