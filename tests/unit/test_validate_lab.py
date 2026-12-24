"""Gabarito de laboratório (marcações vuln-code-snippet do OWASP Juice Shop)."""
import json

from scripts import validate_lab as vl

CODE = """import x
// vuln-code-snippet start sqlChallenge xssChallenge
function a () {
  db.query('SELECT ' + req.body.q) // vuln-code-snippet vuln-line sqlChallenge
  const ok = 1 // vuln-code-snippet neutral-line sqlChallenge
  el.innerHTML = q // vuln-code-snippet vuln-line xssChallenge
  return ok
}
// vuln-code-snippet end sqlChallenge xssChallenge
// vuln-code-snippet start logicChallenge
const route = { path: 'admin' } // vuln-code-snippet vuln-line logicChallenge
// vuln-code-snippet end logicChallenge
"""


def _project(tmp_path):
    (tmp_path / "routes").mkdir(parents=True)
    (tmp_path / "routes" / "a.ts").write_text(CODE, encoding="utf-8")
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts" / "W.sol").write_text(
        "// vuln-code-snippet start web3Challenge\nx // vuln-code-snippet vuln-line web3Challenge\n"
        "// vuln-code-snippet end web3Challenge\n", encoding="utf-8")
    (tmp_path / "test").mkdir()                                       # testes são ignorados
    (tmp_path / "test" / "t.ts").write_text(CODE, encoding="utf-8")
    (tmp_path / "data" / "static").mkdir(parents=True)
    (tmp_path / "data" / "static" / "challenges.yml").write_text(
        "- {key: sqlChallenge, name: Login Admin, category: Injection}\n", encoding="utf-8")
    return tmp_path


def _f(line, file="routes/a.ts", tool="semgrep", category="code_security"):
    return {"file": file, "category": category, "location": {"start_line": line},
            "tool": {"name": tool, "rule_id": f"r{line}"}}


def test_extrai_trechos_e_linhas(tmp_path):
    snippets = {(s["challenge"], s["file"]): s for s in vl.find_snippets(_project(tmp_path))}
    assert set(snippets) == {("sqlChallenge", "routes/a.ts"), ("xssChallenge", "routes/a.ts"),
                             ("logicChallenge", "routes/a.ts"), ("web3Challenge", "contracts/W.sol")}
    sql = snippets[("sqlChallenge", "routes/a.ts")]
    assert (sql["start"], sql["end"], sql["vuln_lines"]) == (2, 9, [4])
    assert snippets[("xssChallenge", "routes/a.ts")]["vuln_lines"] == [6]
    assert not snippets[("web3Challenge", "contracts/W.sol")]["scannable"]


def test_classifica_linha_trecho_nao_detectado_e_fora_do_alcance(tmp_path):
    project = _project(tmp_path)
    findings = [_f(5, tool="bandit"), _f(4), _f(8, tool="gitleaks", category="secrets"),
                _f(4, file="outro.ts"), _f(11, category="dependency_security")]
    results = {r["challenge"]: r for r in vl.evaluate(vl.find_snippets(project), findings, vl.challenge_info(project))}
    assert results["sqlChallenge"]["status"] == "linha" and results["sqlChallenge"]["tools"] == ["bandit", "semgrep"]
    assert results["sqlChallenge"]["name"] == "Login Admin" and results["sqlChallenge"]["category"] == "Injection"
    assert results["xssChallenge"]["status"] == "linha"                # a 2 linhas do achado da linha 4/8
    assert results["logicChallenge"]["status"] == "não detectado"      # achado de dependência não conta
    assert results["web3Challenge"]["status"] == "fora do alcance"
    summary = vl.summarize(list(results.values()))
    assert summary == {"snippets": 4, "linha": 2, "trecho": 0, "não detectado": 1, "fora do alcance": 1,
                       "in_reach": 3, "line_pct": 67, "line_or_snippet_pct": 67}


def test_achado_longe_da_linha_conta_so_como_trecho(tmp_path):
    project = _project(tmp_path)
    results = {r["challenge"]: r for r in vl.evaluate(vl.find_snippets(project), [_f(9)])}
    assert results["sqlChallenge"]["status"] == "trecho"


def test_cli(tmp_path, capsys):
    project = _project(tmp_path / "p")
    fj = tmp_path / "findings.json"
    fj.write_text(json.dumps({"findings": [_f(4)]}), encoding="utf-8")
    assert vl.main([str(project), str(fj)]) == 0
    assert "Detecção na linha" in capsys.readouterr().out
    assert vl.main([str(project), str(fj), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["linha"] == 2
