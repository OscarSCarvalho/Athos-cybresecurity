"""Converte a saída bruta de cada ferramenta para o formato único (finding.schema.json).

Uso:
    python scripts/normalize_results.py --tool semgrep --raw raw/semgrep.json --target <pasta>
"""
from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common import SEVERITY_ORDER, load_config, validate  # noqa: E402


def get_adapter(tool: str, tools_cfg: dict | None = None) -> ModuleType:
    tools_cfg = tools_cfg or load_config("tools")
    cfg = tools_cfg.get("tools", {}).get(tool)
    if not cfg or not cfg.get("implemented") or not cfg.get("module"):
        raise ValueError(f"Ferramenta sem adaptador implementado: {tool}")
    module = str(cfg["module"])
    # Só adaptadores do próprio engine: a configuração não pode carregar um módulo qualquer.
    if not module.startswith("modules.") or not all(part.isidentifier() for part in module.split(".")):
        raise ValueError(f"Módulo de adaptador inválido para {tool}: {module}")
    return importlib.import_module(module)


def normalize(tool: str, raw, target: Path, severity_cfg: dict | None = None,
              tool_version: str | None = None) -> list[dict]:
    severity_cfg = severity_cfg or load_config("severity")
    findings = get_adapter(tool).normalize(raw, Path(target), severity_cfg, tool_version)
    for f in findings:
        validate(f, "finding")
    return findings


def dedupe(findings: list[dict]) -> list[dict]:
    seen, out = set(), []
    for f in findings:
        if f["fingerprint"] not in seen:
            seen.add(f["fingerprint"])
            out.append(f)
    return out


def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.index(f["severity"]), f.get("file") or "",
                                           f["location"].get("start_line") or 0))


def summarize(findings: list[dict]) -> dict:
    by = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        by[f["severity"]] += 1
    return {"total": len(findings), "by_severity": by}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Normalizador de resultados do Athos")
    parser.add_argument("--tool", required=True)
    parser.add_argument("--raw", required=True, type=Path)
    parser.add_argument("--target", required=True, type=Path)
    args = parser.parse_args(argv)
    raw = json.loads(args.raw.read_text(encoding="utf-8") or "null")
    findings = sort_findings(dedupe(normalize(args.tool, raw, args.target)))
    print(json.dumps(findings, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
