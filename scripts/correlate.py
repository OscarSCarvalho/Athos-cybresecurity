"""Correlação: junta apontamentos de ferramentas diferentes que falam do mesmo problema.

Só vale para código e segredos (Semgrep, Bandit, Gitleaks): várias regras apontam a mesma linha.
As outras áreas já são unificadas pelos adaptadores (dependências por CVE, IaC pelo catálogo,
web por verificação) e, nelas, a mesma linha costuma ter problemas diferentes (o Checkov aponta
o recurso inteiro, linhas 1-30), por isso ficam com um grupo por achado.

Regra: mesmo arquivo + mesma linha inicial + (mesma categoria ou um CWE em comum).
Os achados originais não mudam; o grupo só aponta para eles (finding_ids).

Uso:
    python scripts/correlate.py reports/<auditoria>/findings.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common import SEVERITY_ORDER  # noqa: E402

CORRELATED_CATEGORIES = {"code_security", "secrets"}


def _rank(f: dict) -> tuple:
    """Achado principal do grupo: o mais grave; no empate, o de segredo (pede ação imediata)."""
    return (SEVERITY_ORDER.index(f["severity"]), 0 if f["category"] == "secrets" else 1)


def _related(a: dict, b: dict) -> bool:
    return a["category"] == b["category"] or bool(set(a.get("cwe") or []) & set(b.get("cwe") or []))


def _group(members: list[dict]) -> dict:
    members = sorted(members, key=_rank)
    primary = members[0]
    tools = sorted({m["tool"]["name"] for m in members})
    return {
        "primary_id": primary["id"],
        "finding_ids": [m["id"] for m in members],
        "title": primary["title"],
        "category": primary["category"],
        "severity": primary["severity"],
        "file": primary.get("file"),
        "start_line": (primary.get("location") or {}).get("start_line"),
        # CWE do achado principal primeiro: é o que explica o problema no relatório executivo
        "cwe": list(dict.fromkeys(c for m in members for c in m.get("cwe") or [])),
        "tools": tools,
        "multiple_tools": len(tools) > 1,
        "test_only": all(m.get("context") == "test" for m in members),
    }


def correlate(findings: list[dict]) -> list[dict]:
    """Um grupo por problema, na ordem de severidade. Todo achado fica em exatamente um grupo."""
    buckets: dict[tuple, list[list[dict]]] = {}
    groups: list[list[dict]] = []
    for f in findings:
        line = (f.get("location") or {}).get("start_line")
        if f["category"] not in CORRELATED_CATEGORIES or not f.get("file") or not line:
            groups.append([f])
            continue
        clusters = buckets.setdefault((f["file"], line), [])
        target = next((c for c in clusters if any(_related(f, m) for m in c)), None)
        if target is None:
            target = []
            clusters.append(target)
            groups.append(target)
        target.append(f)
    result = [_group(g) for g in groups]
    return sorted(result, key=lambda g: (SEVERITY_ORDER.index(g["severity"]), -len(g["finding_ids"]),
                                         g["file"] or "", g["start_line"] or 0))


def is_active(group: dict, active_ids: set[str] | None) -> bool:
    """Grupo em aberto: algum achado dele não foi triado como falso positivo/risco aceito."""
    return active_ids is None or any(i in active_ids for i in group["finding_ids"])


def summarize_groups(groups: list[dict], active_ids: set[str] | None = None) -> dict:
    """Contagem dos problemas em aberto (todos, se `active_ids` for None)."""
    active = [g for g in groups if is_active(g, active_ids)]
    by = {s: 0 for s in SEVERITY_ORDER}
    for g in active:
        by[g["severity"]] += 1
    return {"total": len(active), "by_severity": by,
            "multiple_tools": sum(1 for g in active if g["multiple_tools"]),
            "triaged": len(groups) - len(active)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Correlação de achados do Athos")
    parser.add_argument("findings", type=Path)
    args = parser.parse_args(argv)
    audit = json.loads(args.findings.read_text(encoding="utf-8"))
    groups = correlate(audit.get("findings", []))
    print(json.dumps({"summary": summarize_groups(groups), "groups": groups}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
