"""Gabarito de laboratório: mede quantos trechos vulneráveis conhecidos o Athos encontrou.

Usa as marcações `vuln-code-snippet` (convenção do OWASP Juice Shop para os desafios de código):
    // vuln-code-snippet start <desafios...>   início do trecho
    ... // vuln-code-snippet vuln-line <desafios...>   linha vulnerável
    // vuln-code-snippet end <desafios...>     fim do trecho

Para cada desafio, olha os achados de código e segredos (`findings.json`) no mesmo arquivo:
- "linha": algum achado a até 2 linhas de uma linha vulnerável;
- "trecho": algum achado dentro do trecho, mas longe das linhas vulneráveis;
- "não detectado": nada no trecho.
Arquivos em linguagens que as ferramentas não analisam (ex.: Solidity) ficam como "fora do alcance".

Não executa nada: só lê o projeto e o findings.json. Uso:
    python scripts/validate_lab.py <pasta-do-projeto> reports/<auditoria>/findings.json [--json]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common import redact  # noqa: E402

MARKER = re.compile(r"vuln-code-snippet\s+(start|end|vuln-line)\s+([\w\s-]+?)\s*(?:\*/|-->|$)")
SKIP_DIRS = {"node_modules", ".git", "test", "tests", ".ai", "dist", "build"}
SKIP_FILES = {"codingChallenges.ts"}          # lê as marcações; não é código vulnerável
SCANNABLE = {".ts", ".js", ".py", ".java", ".go", ".rb", ".php", ".cs", ".kt", ".swift", ".html",
             ".yml", ".yaml", ".tf", ".json", ".xml"}
CODE_CATEGORIES = {"code_security", "secrets", "infrastructure_security", "container_security"}
NEAR = 2


def find_snippets(project: Path) -> list[dict]:
    """Um item por (desafio, arquivo): linhas do trecho e linhas vulneráveis."""
    snippets: dict[tuple[str, str], dict] = {}
    for file in sorted(Path(project).rglob("*")):
        rel = file.relative_to(project)
        if not file.is_file() or SKIP_DIRS & set(rel.parts) or file.name in SKIP_FILES:
            continue
        try:
            text = file.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if "vuln-code-snippet" not in text:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for kind, names in MARKER.findall(line):
                for name in names.split():
                    item = snippets.setdefault((name, rel.as_posix()), {
                        "challenge": name, "file": rel.as_posix(), "start": None, "end": None, "vuln_lines": [],
                        "scannable": file.suffix.lower() in SCANNABLE})
                    if kind == "start":
                        item["start"] = n
                    elif kind == "end":
                        item["end"] = n
                    else:
                        item["vuln_lines"].append(n)
    return [s for s in snippets.values() if s["vuln_lines"]]


def challenge_info(project: Path) -> dict[str, dict]:
    path = Path(project) / "data" / "static" / "challenges.yml"
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or []
    return {c["key"]: {"name": c.get("name"), "category": c.get("category")} for c in data if isinstance(c, dict)}


def evaluate(snippets: list[dict], findings: list[dict], info: dict | None = None) -> list[dict]:
    info = info or {}
    by_file: dict[str, list[dict]] = {}
    for f in findings:
        line = (f.get("location") or {}).get("start_line")
        if f.get("file") and line and f.get("category") in CODE_CATEGORIES:
            by_file.setdefault(f["file"], []).append(f)
    results = []
    for s in snippets:
        candidates = by_file.get(s["file"], [])
        start = s["start"] or min(s["vuln_lines"])
        end = s["end"] or max(s["vuln_lines"])
        on_line = [f for f in candidates
                   if any(abs(f["location"]["start_line"] - v) <= NEAR for v in s["vuln_lines"])]
        in_snippet = [f for f in candidates if start <= f["location"]["start_line"] <= end]
        if not s["scannable"]:
            status = "fora do alcance"
        elif on_line:
            status = "linha"
        elif in_snippet:
            status = "trecho"
        else:
            status = "não detectado"
        hits = on_line or in_snippet
        meta = info.get(s["challenge"], {})
        results.append({**s, "name": meta.get("name") or s["challenge"], "category": meta.get("category") or "-",
                        "status": status, "tools": sorted({f["tool"]["name"] for f in hits}),
                        "rules": sorted({str(f["tool"].get("rule_id")) for f in hits})[:5]})
    order = {"linha": 0, "trecho": 1, "não detectado": 2, "fora do alcance": 3}
    return sorted(results, key=lambda r: (order[r["status"]], r["category"], r["name"]))


def summarize(results: list[dict]) -> dict:
    counts = {k: sum(1 for r in results if r["status"] == k)
              for k in ("linha", "trecho", "não detectado", "fora do alcance")}
    in_reach = len(results) - counts["fora do alcance"]
    pct = lambda n: round(100 * n / in_reach) if in_reach else 0  # noqa: E731
    # "linha" é a métrica principal: alguns trechos têm centenas de linhas, então "trecho" é só parcial
    return {"snippets": len(results), **counts, "in_reach": in_reach,
            "line_pct": pct(counts["linha"]), "line_or_snippet_pct": pct(counts["linha"] + counts["trecho"])}


def to_markdown(results: list[dict], summary: dict) -> str:
    lines = [f"Trechos vulneráveis marcados: **{summary['snippets']}** ({summary['in_reach']} em linguagens "
             f"que as ferramentas analisam). Na linha: **{summary['linha']}** · no trecho: **{summary['trecho']}** · "
             f"não detectados: **{summary['não detectado']}** · fora do alcance: {summary['fora do alcance']}. "
             f"Detecção na linha: **{summary['line_pct']}%** dos trechos ao alcance "
             f"({summary['line_or_snippet_pct']}% contando os parciais).", "",
             "| Resultado | Desafio | Categoria | Arquivo | Linhas vulneráveis | Ferramentas |",
             "| --- | --- | --- | --- | --- | --- |"]
    for r in results:
        lines.append(f"| {r['status']} | {redact(r['name'])} | {r['category']} | `{r['file']}` | "
                     f"{', '.join(map(str, r['vuln_lines']))} | {', '.join(r['tools']) or '-'} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gabarito de laboratório (marcações vuln-code-snippet)")
    parser.add_argument("project", type=Path)
    parser.add_argument("findings", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    audit = json.loads(args.findings.read_text(encoding="utf-8"))
    results = evaluate(find_snippets(args.project), audit.get("findings", []), challenge_info(args.project))
    summary = summarize(results)
    if args.json:
        print(json.dumps({"summary": summary, "results": results}, indent=2, ensure_ascii=False))
    else:
        print(to_markdown(results, summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
