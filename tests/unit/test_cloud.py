"""Adaptador Prowler: saída real da conta de laboratório (já limpa, com o número da conta trocado
por 123456789012) e saída OCSF sintética para a limpeza."""
import json
import re

from conftest import FIXTURES
from modules.cloud_security import prowler_adapter
from scripts.normalize_results import normalize

FAKE_SECRET = "lab-cloud-segredo-falso-0001"


def fixture_raw():
    return json.loads((FIXTURES / "raw" / "prowler_report.json").read_text(encoding="utf-8"))


def ocsf(status, check, uid, name, service="iam", severity="High", data=None):
    """Uma entrada no formato OCSF do Prowler (só os campos que o Athos usa, mais resources[].data)."""
    return {"status_code": status, "severity": severity, "message": f"{name}: {check} {status}",
            "metadata": {"event_code": check, "product": {"version": "5.55.0"}},
            "finding_info": {"title": f"Título de {check}", "uid": f"prowler-aws-{check}-{uid}"},
            "cloud": {"provider": "aws", "region": "us-east-1", "account": {"uid": "123456789012"}},
            "risk_details": "Risco.", "remediation": {"desc": "Corrija.", "references": ["https://hub.prowler.com/x"]},
            "unmapped": {"related_url": "", "compliance": {"CIS-5.0": ["1.1"]}},
            "resources": [{"uid": uid, "name": name, "type": "AwsIamUser", "region": "us-east-1",
                           "group": {"name": service}, "data": data or {}}]}


def test_prowler_laboratorio():
    findings = normalize("prowler", fixture_raw(), ".")
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f["tool"]["rule_id"], []).append(f)
    assert len(findings) == 21
    assert {f["category"] for f in findings} == {"cloud_security"}
    admin = by_rule["iam_aws_attached_policy_no_administrative_privileges"][0]
    assert admin["severity"] == "Critical" and admin["title"].startswith("AWS policy AdministratorAccess")
    assert admin["location"]["endpoint"] == "arn:aws:iam::aws:policy/AdministratorAccess" and admin["file"] is None
    mfa = by_rule["iam_user_hardware_mfa_enabled"][0]
    assert mfa["severity"] == "High" and "does not have any type of MFA" in mfa["title"]   # o problema, não o desejado
    assert len(by_rule["iam_policy_attached_only_to_group_or_roles"]) == 2   # mesma pessoa, políticas diferentes
    assert all(f["tool"]["version"] == "5.55.0" for f in findings)
    accounts = set(re.findall(r"arn:aws:[a-z0-9-]*:[a-z0-9-]*:(\d{12}):", json.dumps(fixture_raw())))
    assert accounts == {"123456789012"}                       # só a conta fictícia (a real nunca entra no repo)


def test_sanitize_tira_configuracao_dos_recursos_e_conta_por_servico():
    raw = [ocsf("FAIL", "iam_user_mfa", "arn:aws:iam::123456789012:user/a", "a", data={"senha": FAKE_SECRET}),
           ocsf("PASS", "s3_bucket_public_access", "arn:aws:s3:::b", "b", service="s3", data={"x": FAKE_SECRET}),
           ocsf("MANUAL", "iam_manual", "arn:aws:iam::123456789012:root", "root")]
    clean = prowler_adapter.sanitize_raw(raw)
    text = json.dumps(clean)
    assert FAKE_SECRET not in text and "compliance" not in text
    assert clean["summary"] == {"PASS": 1, "FAIL": 1, "MANUAL": 1}
    assert clean["by_service"] == {"iam": {"PASS": 0, "FAIL": 1, "MANUAL": 1}, "s3": {"PASS": 1, "FAIL": 0, "MANUAL": 0}}
    assert clean["passed_checks"] == ["s3_bucket_public_access"]
    assert prowler_adapter.sanitize_raw(clean) is clean                       # já limpa: não muda
    findings = normalize("prowler", raw, ".")
    assert [f["tool"]["rule_id"] for f in findings] == ["iam_user_mfa"]       # só FAIL vira achado
    assert normalize("prowler", clean, ".")[0]["fingerprint"] == findings[0]["fingerprint"]


def test_comando_usa_so_a_aprovacao(tmp_path):
    approval = {"profile": "athos-prowler", "regions": ["us-east-1"], "services": ["iam", "s3"]}
    cmd = prowler_adapter.build_command("docker", tmp_path, tmp_path / "raw.json", {"runtime": {"approval": approval}})
    assert cmd[1].endswith("prowler_scan.py")
    assert cmd[cmd.index("--profile") + 1] == "athos-prowler"
    assert cmd[cmd.index("--services") + 1:cmd.index("--output")] == ["iam", "s3"]
    assert prowler_adapter.timeout({}) > prowler_adapter.SCAN_TIMEOUT
