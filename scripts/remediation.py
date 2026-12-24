"""Plano de remediação: transforma achados em ações, ordenadas por prioridade.

Uma ação pode resolver vários achados:
- dependências: uma ação por pacote/versão/manifesto ("atualizar lodash 4.17.15 para 4.17.21"
  resolve todas as CVEs daquele pacote), com a maior versão corrigida entre os achados;
- código e segredos: uma ação por grupo da correlação (mesma linha, várias ferramentas);
- cloud: uma ação por verificação do Prowler (a mesma regra em vários recursos);
- demais áreas: uma ação por título (IaC, mobile e web já têm títulos do catálogo do Athos).

Prioridade: P1 (imediata) = Critical ou segredo exposto; P2 = High; P3 = Medium; P4 = Low/Info.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from modules.dependency_security.sca import version_key  # noqa: E402
from scripts.common import SEVERITY_ORDER, load_config  # noqa: E402
from scripts.correlate import correlate  # noqa: E402

PRIORITY_LABEL = {"P1": "Imediata", "P2": "Curto prazo", "P3": "Médio prazo", "P4": "Quando possível"}
GENERIC_RECOMMENDATION = "Revisar o trecho apontado"
MAX_LOCATIONS = 10


def priority(severity: str, category: str) -> str:
    if severity == "Critical" or (category == "secrets" and severity == "High"):
        return "P1"
    return {"High": "P2", "Medium": "P3"}.get(severity, "P4")


def location(f: dict) -> str:
    loc = f.get("location") or {}
    if f.get("file"):
        return f"{f['file']}:{loc['start_line']}" if loc.get("start_line") else f["file"]
    return loc.get("endpoint") or "-"


def _key(group: dict, primary: dict) -> tuple:
    pkg = primary.get("package")
    if primary["category"] == "dependency_security" and pkg:
        return ("dep", pkg.get("ecosystem"), pkg["name"], pkg.get("version"), primary.get("file"))
    if primary["category"] in ("secrets", "code_security"):
        return ("group", group["primary_id"])
    if primary["category"] == "cloud_security":
        return ("rule", primary["category"], primary["tool"].get("rule_id"))
    return ("title", primary["category"], primary["title"])


def _recommendation(members: list[dict], cwes: list[str], fixes: dict) -> str:
    """A recomendação mais útil: a da ferramenta; se ela só diz "revise o trecho", a correção-padrão
    do tipo de falha (config/explanations.yaml, fix_by_cwe)."""
    recs = [m.get("recommendation") or "" for m in members]
    specific = next((r for r in recs if r and not r.startswith(GENERIC_RECOMMENDATION)), None)
    if specific:
        return specific
    fix = next((fixes[c] for c in cwes if c in fixes), None)
    return f"{fix} Detalhes de cada regra no relatório técnico." if fix else (recs[0] or "-")


def _dependency_action(members: list[dict]) -> tuple[str, str, list[str]]:
    pkg = members[0]["package"]
    name, version, manifest = pkg["name"], pkg.get("version") or "?", members[0].get("file") or "-"
    fixes = [m["package"].get("fixed_version") for m in members if m["package"].get("fixed_version")]
    without_fix = len(members) - len(fixes)
    notes = []
    if fixes:
        target = max(fixes, key=version_key)
        title = f"Atualizar {name} {version} para {target} ou superior ({manifest})"
        text = (f"Atualize {name} para a versão {target} ou superior e rode os testes do projeto. "
                "Se for dependência indireta, atualize o pacote que a traz.")
        if without_fix:
            notes.append(f"{without_fix} vulnerabilidade(s) deste pacote não têm versão corrigida; "
                         "a atualização não resolve essas.")
    else:
        title = f"Substituir ou mitigar {name} {version} (sem versão corrigida) ({manifest})"
        text = ("Não há versão corrigida. Avalie trocar a biblioteca, remover o uso da função afetada "
                "ou aplicar mitigação, e acompanhe o aviso de segurança.")
    return title, text, notes


def build_actions(findings: list[dict], groups: list[dict] | None = None,
                  fixes: dict | None = None) -> list[dict]:
    groups = groups if groups is not None else correlate(findings)
    fixes = fixes if fixes is not None else load_config("explanations").get("fix_by_cwe") or {}
    by_id = {f["id"]: f for f in findings}
    buckets: dict[tuple, dict] = {}
    for g in groups:
        members = [by_id[i] for i in g["finding_ids"] if i in by_id]
        if not members:
            continue
        bucket = buckets.setdefault(_key(g, members[0]), {"groups": [], "members": []})
        bucket["groups"].append(g)
        bucket["members"].extend(members)

    actions = []
    for key, b in buckets.items():
        members = sorted(b["members"], key=lambda f: SEVERITY_ORDER.index(f["severity"]))
        primary = members[0]
        severity, category = primary["severity"], primary["category"]
        cwes = list(dict.fromkeys(c for g in b["groups"] for c in g.get("cwe") or []))
        notes: list[str] = []
        if key[0] == "dep":
            title, text, notes = _dependency_action(members)
        elif category == "secrets":
            title = f"Revogar e trocar a credencial exposta em {location(primary)}"
            text = _recommendation(members, cwes, fixes)
        elif category == "code_security":
            title = f"Corrigir: {primary['title']} ({location(primary)})"
            text = _recommendation(members, cwes, fixes)
        else:
            title = primary["title"]
            text = _recommendation(members, cwes, fixes)
        locations = sorted({location(m) for m in members})
        test_only = all(m.get("context") == "test" for m in members)
        if test_only:
            notes.append("Só em arquivos de teste/exemplo: confira se o valor ou a configuração é real "
                         "antes de priorizar.")
        actions.append({
            "priority": priority(severity, category),
            "severity": severity,
            "category": category,
            "title": title,
            "action": text,
            "notes": notes,
            "locations": locations[:MAX_LOCATIONS],
            "more_locations": max(0, len(locations) - MAX_LOCATIONS),
            "problems": len(b["groups"]),
            "finding_ids": [m["id"] for m in members],
            "cves": sorted({m["cve"] for m in members if m.get("cve")}),
            "test_only": test_only,
        })
    actions.sort(key=lambda a: (a["priority"], a["test_only"], SEVERITY_ORDER.index(a["severity"]),
                                -a["problems"], -len(a["finding_ids"]), a["title"]))
    for n, a in enumerate(actions, 1):
        a["id"] = f"ACT-{n:02d}"
    return actions
