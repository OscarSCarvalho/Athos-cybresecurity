"""Garante que configs, catálogo e políticas são coerentes entre si."""
import importlib
import json

from scripts.common import SCHEMAS_DIR, SEVERITY_ORDER, load_config


def test_toda_ferramenta_tem_operacao_na_politica():
    ops = load_config("policies")["operations"]
    for name, cfg in load_config("tools")["tools"].items():
        assert cfg["operation"] in ops, name
        assert cfg.get("license"), name
        assert cfg.get("triggers"), name


def test_ferramentas_implementadas_tem_adaptador():
    for name, cfg in load_config("tools")["tools"].items():
        if cfg.get("implemented"):
            mod = importlib.import_module(cfg["module"])
            assert mod.TOOL == name
            assert callable(mod.build_command) and callable(mod.normalize)


def test_niveis_de_aprovacao_validos():
    valid = {"automatic", "initial", "explicit", "specific", "never_automatic"}
    for op, cfg in load_config("policies")["operations"].items():
        assert cfg["approval"] in valid, op


def test_operacoes_sensiveis_exigem_aprovacao_forte():
    ops = load_config("policies")["operations"]
    for op in ["dast", "api_testing", "mobile_reversing", "cloud_audit"]:
        assert ops[op]["approval"] == "explicit"
    assert ops["exploitation"]["approval"] == "specific"
    assert ops["modify_code"]["approval"] == "never_automatic"


def test_severidades_coerentes():
    levels = [lvl["name"] for lvl in load_config("severity")["levels"]]
    assert levels == SEVERITY_ORDER
    for mapping in load_config("severity")["tool_mapping"].values():
        assert set(mapping.values()) <= set(SEVERITY_ORDER)


def test_autorizacao_padrao_vem_bloqueada():
    assert load_config("authorization")["authorized"] is False


def test_schemas_sao_json_valido():
    for file in SCHEMAS_DIR.glob("*.schema.json"):
        assert json.loads(file.read_text(encoding="utf-8"))["$id"]
