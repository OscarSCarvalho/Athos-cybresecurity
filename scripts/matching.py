"""Casa achados de duas listas (auditoria anterior x atual, ou triagem x auditoria).

1. pelo fingerprint (impressão digital exata do achado);
2. o que sobrar, pela chave "solta": ferramenta + regra + arquivo (ou endpoint), sem a linha.
   Corrigir o código costuma mudar os números das linhas, e o fingerprint do Semgrep, do Bandit e
   do Gitleaks inclui a linha; sem este passo, "mudou de lugar" pareceria "corrigido + novo".
   Na chave solta, o casamento é um para um, na ordem das linhas. Com `unique_only=True` (triagem)
   só casa quando a chave é única dos dois lados: na dúvida, a decisão não se aplica e o achado
   volta a aparecer, em vez de esconder o achado errado.
"""
from __future__ import annotations


def loose_key(f: dict) -> tuple:
    tool = f.get("tool") or {}
    where = f.get("file") or (f.get("location") or {}).get("endpoint")
    return (tool.get("name"), tool.get("rule_id"), where)


def _line(f: dict) -> int:
    return (f.get("location") or {}).get("start_line") or 0


def match(old: list[dict], new: list[dict],
          unique_only: bool = False) -> tuple[list[tuple[dict, dict]], list[dict], list[dict]]:
    """Devolve (pares (antigo, novo), só no antigo, só no novo)."""
    pairs: list[tuple[dict, dict]] = []
    new_by_fp: dict[str, list[dict]] = {}
    for f in new:
        new_by_fp.setdefault(f.get("fingerprint"), []).append(f)
    old_left = []
    for o in old:
        candidates = new_by_fp.get(o.get("fingerprint")) or []
        if o.get("fingerprint") and candidates:
            pairs.append((o, candidates.pop(0)))
        else:
            old_left.append(o)
    used = {id(n) for _, n in pairs}
    new_left = [f for f in new if id(f) not in used]

    by_key: dict[tuple, list[dict]] = {}
    for f in sorted(new_left, key=_line):
        by_key.setdefault(loose_key(f), []).append(f)
    old_count: dict[tuple, int] = {}
    for o in old_left:
        old_count[loose_key(o)] = old_count.get(loose_key(o), 0) + 1
    old_only = []
    for o in sorted(old_left, key=_line):
        candidates = by_key.get(loose_key(o)) or []
        ambiguous = unique_only and (len(candidates) != 1 or old_count[loose_key(o)] != 1)
        if candidates and loose_key(o)[0] and not ambiguous:
            pairs.append((o, candidates.pop(0)))
        else:
            old_only.append(o)
    used = {id(n) for _, n in pairs}
    return pairs, old_only, [f for f in new if id(f) not in used]
