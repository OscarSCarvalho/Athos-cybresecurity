"""Reteste: compara a auditoria atual com uma anterior do mesmo projeto.

- corrigido (fixed): estava na anterior, não está na atual E a ferramenta que o encontrou rodou
  com sucesso agora. Se ela não rodou (fora do escopo, falhou, não instalada), o achado fica
  "não verificado": a ausência não prova nada;
- continua (still_open): está nas duas;
- novo (new): só na atual. `tool_in_baseline: false` quando a ferramenta nem rodou na anterior
  (o achado pode ser antigo, só não tinha sido procurado).

O casamento usa scripts/matching.py (fingerprint e, sem ele, ferramenta + regra + arquivo,
sem a linha), porque corrigir o código muda os números das linhas.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common import SEVERITY_ORDER, redact, slug  # noqa: E402
from scripts.matching import match  # noqa: E402
from scripts.remediation import location  # noqa: E402


class RetestError(ValueError):
    pass


def load_baseline(path: Path, target: Path) -> dict:
    """Lê o findings.json anterior e confere que é do mesmo projeto."""
    path = Path(path)
    if path.is_dir():
        path = path / "findings.json"
    if not path.is_file():
        raise RetestError(f"Auditoria anterior não encontrada: {path}")
    try:
        audit = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RetestError(f"findings.json anterior inválido: {exc}") from None
    if not isinstance(audit, dict) or "findings" not in audit or "audit_id" not in audit:
        raise RetestError("O arquivo indicado não é um findings.json do Athos")
    if slug(Path(str(audit.get("target", ""))).name) != slug(Path(target).name):
        raise RetestError(f"A auditoria anterior ({audit['audit_id']}) é de outro projeto: "
                          f"{Path(str(audit.get('target'))).name}")
    return audit


def _ok_tools(audit: dict) -> set[str]:
    return {r["tool"] for r in audit.get("tool_results", []) if r.get("status") == "success"}


def _item(f: dict, current_id: str | None, previous_id: str | None, **extra) -> dict:
    return {"id": current_id, "previous_id": previous_id, "title": redact(f["title"])[:200],
            "severity": f["severity"], "category": f.get("category", ""), "tool": f["tool"]["name"],
            "location": location(f), "status": f.get("status", "Open"), **extra}


def _sorted(items: list[dict]) -> list[dict]:
    return sorted(items, key=lambda i: (SEVERITY_ORDER.index(i["severity"]), i["location"], i["title"]))


def compare(baseline: dict, findings: list[dict], tool_results: list[dict]) -> dict:
    pairs, old_only, new_only = match(baseline.get("findings", []), findings)
    ran_now, ran_before = _ok_tools({"tool_results": tool_results}), _ok_tools(baseline)
    fixed = [_item(o, None, o["id"], status="Fixed") for o in old_only if o["tool"]["name"] in ran_now]
    not_verified = [_item(o, None, o["id"]) for o in old_only if o["tool"]["name"] not in ran_now]
    still = [_item(n, n["id"], o["id"]) for o, n in pairs]
    new = [_item(n, n["id"], None, tool_in_baseline=n["tool"]["name"] in ran_before) for n in new_only]
    result = {"baseline_id": baseline["audit_id"], "baseline_created_at": baseline.get("created_at"),
              "fixed": _sorted(fixed), "still_open": _sorted(still), "new": _sorted(new),
              "not_verified": _sorted(not_verified)}
    result["counts"] = {k: len(result[k]) for k in ("fixed", "still_open", "new", "not_verified")}
    return result
