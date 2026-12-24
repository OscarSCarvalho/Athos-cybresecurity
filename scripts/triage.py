"""Triagem: decisões humanas sobre achados (falso positivo, confirmado, risco aceito).

As decisões ficam em reports/triage/<projeto>.yaml (fora do git) e valem para as próximas
auditorias do projeto. Modo Guided: o Claude pode analisar o código e SUGERIR uma decisão, mas
quem decide é o responsável; toda decisão exige motivo, nome e data.

- false_positive -> status "False Positive": sai da contagem e do plano de ações, continua
  listado no relatório técnico (seção de triados);
- confirmed      -> status "Confirmed", verificação "confirmed": continua em aberto;
- accepted_risk  -> status "Accepted Risk": real, mas aceito; sai do plano de ações e aparece
  no relatório. Use `expires_at` para revisar a decisão depois.

A decisão sobre o achado principal de um grupo da correlação vale para o grupo inteiro.
Decisões vencidas (`expires_at` no passado) são ignoradas e aparecem como "revisar".

Uso:
    python scripts/triage.py list reports/<auditoria>/findings.json
    python scripts/triage.py add reports/<auditoria>/findings.json --id ATH-SG-xxxx \\
        --status false_positive --reason "valor fixo, não vem do usuário" --by "Oscar"
    python scripts/triage.py apply reports/<auditoria>/findings.json   # reaplica e refaz os relatórios
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common import ENGINE_ROOT, load_config, redact, slug, utc_now, write_json  # noqa: E402
from scripts.matching import match  # noqa: E402

STATUS = {"false_positive": "False Positive", "confirmed": "Confirmed", "accepted_risk": "Accepted Risk"}
STATUS_PT = {"false_positive": "falso positivo", "confirmed": "confirmado", "accepted_risk": "risco aceito"}
INACTIVE = {"False Positive", "Accepted Risk"}     # fora da contagem de problemas e do plano de ações
HEADER = ("# Triagem do projeto: decisões humanas sobre achados do Athos (modo Guided).\n"
          "# status: false_positive | confirmed | accepted_risk. Motivo, nome e data são obrigatórios.\n"
          "# Gerado/atualizado por scripts/triage.py; pode ser editado à mão. Fora do git (reports/).\n")


class TriageError(ValueError):
    pass


def default_path(target: str | Path, base_dir: Path | None = None) -> Path:
    base = base_dir or ENGINE_ROOT / load_config("settings")["paths"]["reports_dir"]
    return Path(base) / "triage" / f"{slug(Path(str(target)).name)}.yaml"


def _date(value, field: str, n: int) -> str | None:
    if value in (None, ""):
        return None
    try:
        return date.fromisoformat(str(value)).isoformat()
    except ValueError:
        raise TriageError(f"Decisão {n}: '{field}' deve ser uma data AAAA-MM-DD") from None


def load(path: Path) -> list[dict]:
    """Lê e valida o arquivo de triagem. Arquivo ausente = nenhuma decisão."""
    path = Path(path)
    if not path.exists():
        return []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise TriageError(f"Arquivo de triagem inválido ({path.name}): {exc}") from None
    entries = data.get("decisions") if isinstance(data, dict) else None
    if entries is None:
        return []
    if not isinstance(entries, list):
        raise TriageError("Arquivo de triagem: 'decisions' deve ser uma lista")
    out = []
    for n, e in enumerate(entries, 1):
        if not isinstance(e, dict):
            raise TriageError(f"Decisão {n}: formato inválido")
        if e.get("status") not in STATUS:
            raise TriageError(f"Decisão {n}: status deve ser um de {', '.join(STATUS)}")
        for field in ("reason", "decided_by"):
            if not str(e.get(field) or "").strip():
                raise TriageError(f"Decisão {n}: '{field}' é obrigatório (modo Guided)")
        if not (e.get("fingerprint") or e.get("rule_id")):
            raise TriageError(f"Decisão {n}: falta 'fingerprint' (ou tool + rule_id + file)")
        out.append({**e, "decided_at": _date(e.get("decided_at"), "decided_at", n),
                    "expires_at": _date(e.get("expires_at"), "expires_at", n)})
    return out


def _as_finding(e: dict) -> dict:
    """A decisão no formato que o matching entende (sem a linha)."""
    return {"fingerprint": e.get("fingerprint"), "tool": {"name": e.get("tool"), "rule_id": e.get("rule_id")},
            "file": e.get("file"), "location": {"endpoint": e.get("endpoint")}, "_entry": e}


def reset(findings: list[dict]) -> None:
    for f in findings:
        f["status"], f["verification"] = "Open", "detected"
        f.pop("triage", None)


def _set(f: dict, e: dict, inherited_from: str | None = None) -> None:
    f["status"] = STATUS[e["status"]]
    if e["status"] in ("confirmed", "accepted_risk"):
        f["verification"] = "confirmed"
    f["triage"] = {"decision": e["status"], "reason": redact(str(e["reason"]))[:500],
                   "decided_by": str(e["decided_by"]), "decided_at": e.get("decided_at"),
                   "expires_at": e.get("expires_at"), "inherited_from": inherited_from}


def apply(findings: list[dict], groups: list[dict], entries: list[dict], today: date | None = None) -> dict:
    """Aplica as decisões (muta os achados) e devolve o resumo da triagem."""
    today = today or date.today()
    valid = [e for e in entries if not (e.get("expires_at") and date.fromisoformat(e["expires_at"]) < today)]
    expired = [e for e in entries if e not in valid]
    pairs, unmatched, _ = match([_as_finding(e) for e in valid], findings, unique_only=True)
    for entry, f in pairs:
        _set(f, entry["_entry"])
    by_id = {f["id"]: f for f in findings}
    for g in groups:                       # a decisão vale para o problema (o grupo) inteiro
        members = [by_id[i] for i in g["finding_ids"] if i in by_id]
        source = next((m for m in members if m.get("triage") and not m["triage"]["inherited_from"]), None)
        for m in members:
            if source and not m.get("triage"):
                entry = {"status": source["triage"]["decision"], **{k: source["triage"][k] for k in
                         ("reason", "decided_by", "decided_at", "expires_at")}}
                _set(m, entry, inherited_from=source["id"])
    counts = {k: sum(1 for f in findings if (f.get("triage") or {}).get("decision") == k) for k in STATUS}
    return {"decisions": len(entries), "applied": len(pairs), **counts,
            "expired": [{"finding": e.get("finding"), "title": e.get("title"), "status": e["status"],
                         "expires_at": e["expires_at"]} for e in expired],
            "unmatched": len(unmatched)}


def is_active(f: dict) -> bool:
    return f.get("status") not in INACTIVE


# --------------------------------------------------------------------------- #
# Linha de comando
# --------------------------------------------------------------------------- #
def _write(path: Path, project: str, entries: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = yaml.safe_dump({"project": project, "decisions": entries}, allow_unicode=True, sort_keys=False)
    path.write_text(HEADER + body, encoding="utf-8")


def add_decision(audit: dict, finding_id: str, status: str, reason: str, decided_by: str, path: Path,
                 expires_at: str | None = None, today: date | None = None) -> dict:
    if status not in STATUS:
        raise TriageError(f"status deve ser um de {', '.join(STATUS)}")
    if not reason.strip() or not decided_by.strip():
        raise TriageError("Motivo (--reason) e responsável (--by) são obrigatórios (modo Guided)")
    finding = next((f for f in audit.get("findings", []) if f["id"] == finding_id), None)
    if finding is None:
        raise TriageError(f"Achado {finding_id} não está nesta auditoria")
    entry = {"finding": finding["id"], "fingerprint": finding["fingerprint"], "tool": finding["tool"]["name"],
             "rule_id": finding["tool"].get("rule_id"), "file": finding.get("file"),
             "endpoint": (finding.get("location") or {}).get("endpoint"), "title": redact(finding["title"])[:200],
             "status": status, "reason": redact(reason.strip())[:500], "decided_by": decided_by.strip(),
             "decided_at": (today or date.today()).isoformat(), "expires_at": _date(expires_at, "expires_at", 1)}
    entries = [e for e in load(path) if e.get("fingerprint") != finding["fingerprint"]]
    _write(path, slug(Path(str(audit["target"])).name), entries + [entry])
    return entry


def reapply(audit: dict, path: Path, today: date | None = None) -> dict:
    """Reaplica a triagem num findings.json já gerado e refaz plano de ações e contagens."""
    from scripts.correlate import correlate, summarize_groups
    from scripts.remediation import build_actions

    findings = audit["findings"]
    groups = (audit.get("correlation") or {}).get("groups") or correlate(findings)
    reset(findings)
    summary = apply(findings, groups, load(path), today)
    audit["triage"] = {"file": path.name, **summary}
    active = {f["id"] for f in findings if is_active(f)}
    audit["correlation"] = {**summarize_groups(groups, active), "groups": groups}
    audit["remediation"] = build_actions([f for f in findings if f["id"] in active], groups)
    return audit


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Triagem de achados do Athos")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_ in (("list", "mostra os problemas e as decisões"), ("add", "registra uma decisão"),
                        ("apply", "reaplica a triagem e refaz os relatórios")):
        p = sub.add_parser(name, help=help_)
        p.add_argument("findings", type=Path)
        p.add_argument("--triage-file", type=Path, help="padrão: reports/triage/<projeto>.yaml")
        if name == "add":
            p.add_argument("--id", required=True, help="ID do achado (ex.: ATH-SG-1234abcd)")
            p.add_argument("--status", required=True, choices=sorted(STATUS))
            p.add_argument("--reason", required=True)
            p.add_argument("--by", required=True, help="quem decidiu")
            p.add_argument("--expires", help="AAAA-MM-DD (útil para risco aceito)")
    args = parser.parse_args(argv)
    audit = json.loads(args.findings.read_text(encoding="utf-8"))
    path = args.triage_file or default_path(audit["target"])
    try:
        if args.command == "add":
            e = add_decision(audit, args.id, args.status, args.reason, args.by, path, args.expires)
            print(f"Decisão registrada em {path}: {e['finding']} -> {STATUS_PT[e['status']]}")
            print("Para atualizar os relatórios desta auditoria: python scripts/triage.py apply "
                  f"{args.findings}")
        elif args.command == "apply":
            from scripts.common import validate
            from scripts.generate_report import write_reports
            audit = reapply(audit, path)
            validate(audit, "audit")
            write_json(args.findings, audit)
            write_reports(audit, args.findings.parent)
            t = audit["triage"]
            print(f"Triagem aplicada ({utc_now()}): {t['applied']} decisão(ões) casaram com achados; "
                  f"{t['false_positive']} falso(s) positivo(s), {t['confirmed']} confirmado(s), "
                  f"{t['accepted_risk']} risco(s) aceito(s).")
        else:
            import copy
            view = reapply(copy.deepcopy(audit), path)        # só para mostrar; não grava nada
            by_id = {f["id"]: f for f in view["findings"]}
            print("Problemas (a decisão sobre o ID mostrado vale para o grupo inteiro):")
            for g in view["correlation"]["groups"]:
                f = by_id[g["primary_id"]]
                t = f.get("triage")
                mark = f"[{STATUS_PT[t['decision']]}]" if t else "[sem decisão]"
                where = f.get("file") or (f.get("location") or {}).get("endpoint") or "-"
                line = (f.get("location") or {}).get("start_line")
                more = f" (+{len(g['finding_ids']) - 1} apontamento(s))" if len(g["finding_ids"]) > 1 else ""
                print(f"{f['id']:<20} {f['severity']:<13} {mark:<17} {where}{':' + str(line) if line else ''}  "
                      f"{redact(f['title'])[:60]}{more}")
    except TriageError as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
