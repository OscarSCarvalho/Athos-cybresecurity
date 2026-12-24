"""Casamento de achados entre listas (reteste e triagem)."""
from scripts.matching import loose_key, match


def _f(fid, fp=None, rule="r1", file="app.py", line=10, tool="semgrep", endpoint=None):
    return {"id": fid, "fingerprint": fp or f"fp-{fid}", "tool": {"name": tool, "rule_id": rule}, "file": file,
            "location": {"start_line": line, "endpoint": endpoint}}


def test_casa_pelo_fingerprint():
    pairs, old_only, new_only = match([_f("a", "x")], [_f("b", "x", line=99)])
    assert [(o["id"], n["id"]) for o, n in pairs] == [("a", "b")] and old_only == new_only == []


def test_linha_mudou_casa_pela_chave_solta():
    """Corrigir o código desloca as linhas e muda o fingerprint; não é 'corrigido + novo'."""
    pairs, old_only, new_only = match([_f("a", line=10)], [_f("b", line=12)])
    assert [(o["id"], n["id"]) for o, n in pairs] == [("a", "b")]


def test_chave_solta_um_para_um_na_ordem_das_linhas():
    old = [_f("a1", line=10), _f("a2", line=20)]
    pairs, old_only, new_only = match(old, [_f("b1", line=15)])
    assert [(o["id"], n["id"]) for o, n in pairs] == [("a1", "b1")]
    assert [o["id"] for o in old_only] == ["a2"] and new_only == []


def test_unique_only_nao_casa_quando_ha_duvida():
    old = [_f("t", line=0)]
    new = [_f("b1", line=15), _f("b2", line=30)]
    pairs, old_only, new_only = match(old, new, unique_only=True)
    assert pairs == [] and len(old_only) == 1 and len(new_only) == 2
    pairs, _, _ = match(old, new[:1], unique_only=True)
    assert len(pairs) == 1


def test_regra_ou_arquivo_diferente_nao_casa():
    pairs, old_only, new_only = match([_f("a")], [_f("b", rule="r2"), _f("c", file="outro.py")])
    assert pairs == [] and len(old_only) == 1 and len(new_only) == 2


def test_endpoint_quando_nao_ha_arquivo():
    a = _f("a", file=None, line=None, endpoint="arn:aws:iam::123456789012:user/x", tool="prowler")
    assert loose_key(a) == ("prowler", "r1", "arn:aws:iam::123456789012:user/x")
    pairs, _, _ = match([a], [{**a, "id": "b", "fingerprint": "outro"}])
    assert len(pairs) == 1


def test_listas_vazias():
    assert match([], []) == ([], [], [])
    assert match([_f("a")], []) == ([], [_f("a")], [])
