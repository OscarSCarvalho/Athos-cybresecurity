"""Inventário tecnológico: identifica linguagens, frameworks, bancos, infra, mobile e APIs.

Operação "automatic" do modo Guided: apenas lê nomes e metadados de arquivos de projeto.

Uso:
    python scripts/detect_stack.py <pasta-do-projeto> [--json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common import load_config  # noqa: E402

EXTENSIONS = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript", ".java": "java",
    ".kt": "kotlin", ".kts": "kotlin", ".go": "go", ".cs": "csharp", ".php": "php",
    ".rb": "ruby", ".swift": "swift", ".rs": "rust", ".scala": "scala", ".dart": "dart",
    ".c": "c_cpp", ".cc": "c_cpp", ".cpp": "c_cpp", ".h": "c_cpp", ".hpp": "c_cpp",
}

PY_DEPS = {
    "django": ("frameworks", "django"), "djangorestframework": ("api", "api"),
    "flask": ("frameworks", "flask"), "fastapi": ("frameworks", "fastapi"),
    "psycopg": ("databases", "postgresql"), "psycopg2": ("databases", "postgresql"),
    "psycopg2-binary": ("databases", "postgresql"), "asyncpg": ("databases", "postgresql"),
    "pymysql": ("databases", "mysql"), "mysqlclient": ("databases", "mysql"),
    "pymongo": ("databases", "mongodb"), "redis": ("databases", "redis"),
    "sqlalchemy": ("databases", "sql_orm"), "boto3": ("cloud", "aws"),
}
JS_DEPS = {
    "react": ("frameworks", "react"), "next": ("frameworks", "nextjs"), "vue": ("frameworks", "vue"),
    "@angular/core": ("frameworks", "angular"), "express": ("frameworks", "express"),
    "@nestjs/core": ("frameworks", "nestjs"), "react-native": ("mobile", "react_native"),
    "pg": ("databases", "postgresql"), "mysql": ("databases", "mysql"), "mysql2": ("databases", "mysql"),
    "mongoose": ("databases", "mongodb"), "mongodb": ("databases", "mongodb"),
    "sqlite3": ("databases", "sqlite"), "prisma": ("databases", "sql_orm"),
    "@prisma/client": ("databases", "sql_orm"), "redis": ("databases", "redis"),
    "aws-sdk": ("cloud", "aws"), "@aws-sdk/client-s3": ("cloud", "aws"),
}
# Manifestos e lockfiles que o SCA (OSV-Scanner/Trivy) sabe ler
DEPENDENCY_MANIFESTS = {
    "pyproject.toml", "pipfile", "pipfile.lock", "poetry.lock", "uv.lock", "package.json",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.mod", "go.sum", "pom.xml",
    "build.gradle", "build.gradle.kts", "gradle.lockfile", "gemfile", "gemfile.lock",
    "composer.json", "composer.lock", "cargo.toml", "cargo.lock", "packages.lock.json",
    "pubspec.lock", "mix.lock",
}
FRONTEND = {"react", "nextjs", "vue", "angular"}
API_FRAMEWORKS = {"fastapi", "express", "nestjs", "flask", "django", "spring_boot"}

CATEGORIES = ["languages", "frameworks", "databases", "infrastructure", "cloud", "mobile", "api",
              "dependencies"]


class StackDetector:
    def __init__(self, target: Path, exclude_dirs: list[str], max_files: int):
        self.target = target.resolve()
        self.exclude = set(exclude_dirs)
        self.max_files = max_files
        self.languages: Counter = Counter()
        self.found: dict[str, set] = defaultdict(set)
        self.evidence: dict[str, list] = defaultdict(list)
        self.files_scanned = 0
        self.truncated = False

    def add(self, category: str, tag: str, path: Path) -> None:
        self.found[category].add(tag)
        rel = path.relative_to(self.target).as_posix()
        if len(self.evidence[tag]) < 5 and rel not in self.evidence[tag]:
            self.evidence[tag].append(rel)

    # ------------------------------------------------------------------ #
    def run(self) -> dict:
        for dirpath, dirnames, filenames in os.walk(self.target):
            dirnames[:] = [d for d in dirnames if d not in self.exclude]
            current = Path(dirpath)
            for d in dirnames:
                if d.endswith(".xcodeproj"):
                    self.add("mobile", "ios", current / d)
            for name in filenames:
                if self.files_scanned >= self.max_files:
                    self.truncated = True
                    return self.result()
                self.files_scanned += 1
                self.inspect(current / name)
        return self.result()

    def inspect(self, path: Path) -> None:
        name = path.name
        lower = name.lower()
        ext = path.suffix.lower()

        if ext in EXTENSIONS:
            lang = EXTENSIONS[ext]
            self.languages[lang] += 1
            if len(self.evidence[lang]) < 3:
                self.evidence[lang].append(path.relative_to(self.target).as_posix())
        if ext == ".html":
            self.add("frameworks", "web_frontend", path)
        if ext == ".sql":
            self.add("databases", "sql", path)

        # Dependências / manifestos
        if lower in DEPENDENCY_MANIFESTS or ext == ".csproj" or (lower.startswith("requirements") and ext == ".txt"):
            self.add("dependencies", "dependency_manifest", path)
        if lower.startswith("requirements") and ext == ".txt" or lower in ("pyproject.toml", "pipfile"):
            self._python_deps(path)
        elif lower == "manage.py":
            self.add("frameworks", "django", path)
        elif lower == "package.json":
            self._js_deps(path)
        elif lower in ("pom.xml", "build.gradle", "build.gradle.kts"):
            if "spring-boot" in self._read(path):
                self.add("frameworks", "spring_boot", path)
        elif lower == "composer.json" and "laravel/framework" in self._read(path):
            self.add("frameworks", "laravel", path)
        elif lower == "gemfile" and "rails" in self._read(path):
            self.add("frameworks", "rails", path)

        # Infraestrutura
        if lower.startswith("dockerfile") or lower.endswith(".dockerfile"):
            self.add("infrastructure", "docker", path)
        if lower in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            self.add("infrastructure", "docker", path)
            self.add("infrastructure", "docker_compose", path)
        if ext == ".tf":
            self.add("infrastructure", "terraform", path)
            if 'provider "aws"' in self._read(path) or "aws_" in self._read(path):
                self.add("cloud", "aws", path)
        if lower == "chart.yaml":
            self.add("infrastructure", "helm", path)
            self.add("infrastructure", "kubernetes", path)
        if ext in (".yaml", ".yml", ".json"):
            head = self._read(path, 4096)
            if "AWSTemplateFormatVersion" in head:
                self.add("infrastructure", "cloudformation", path)
                self.add("cloud", "aws", path)
            elif ext != ".json" and "apiVersion:" in head and "kind:" in head:
                self.add("infrastructure", "kubernetes", path)
            if lower.startswith(("openapi", "swagger")) or '"openapi"' in head[:300] \
                    or head.lstrip().startswith(("openapi:", "swagger:")):
                self.add("api", "openapi", path)
                self.add("api", "api", path)

        # Mobile
        if lower == "androidmanifest.xml":
            self.add("mobile", "android", path)
        elif ext == ".apk" or ext == ".aab":
            self.add("mobile", "android", path)
            self.add("mobile", "android_package", path)
        elif ext == ".ipa":
            self.add("mobile", "ios", path)
            self.add("mobile", "ios_package", path)
        elif lower == "info.plist":
            self.add("mobile", "ios", path)
        elif lower == "pubspec.yaml":
            self.add("mobile", "flutter", path)

    # ------------------------------------------------------------------ #
    @staticmethod
    def _read(path: Path, limit: int = 200_000) -> str:
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                return fh.read(limit)
        except OSError:
            return ""

    def _python_deps(self, path: Path) -> None:
        text = self._read(path).lower()
        for dep, (cat, tag) in PY_DEPS.items():
            # nome exato do pacote (evita "psycopg" casar com "psycopg2" ou "django-redis")
            if re.search(rf"(^|[\s\"'\[,]){re.escape(dep)}([\s=<>~!\[\"';,]|$)", text, re.M):
                self._add_tag(cat, tag, path)

    def _js_deps(self, path: Path) -> None:
        try:
            data = json.loads(self._read(path))
        except (json.JSONDecodeError, ValueError):
            return
        deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
        for dep, (cat, tag) in JS_DEPS.items():
            if dep in deps:
                self._add_tag(cat, tag, path)

    def _add_tag(self, cat: str, tag: str, path: Path) -> None:
        if cat == "mobile" and tag == "react_native":
            self.add("mobile", "android", path)
            self.add("mobile", "ios", path)
        self.add(cat, tag, path)

    def result(self) -> dict:
        frameworks = self.found["frameworks"]
        if frameworks & FRONTEND:
            frameworks.add("web_frontend")
        if frameworks & API_FRAMEWORKS:
            self.found["api"].add("api")

        stack = {
            "target": str(self.target),
            "languages": dict(self.languages.most_common()),
            **{c: sorted(self.found[c]) for c in CATEGORIES if c != "languages"},
            "files_scanned": self.files_scanned,
            "truncated": self.truncated,
        }
        tags = set(stack["languages"])
        for c in CATEGORIES[1:]:
            tags.update(stack[c])
        stack["tags"] = sorted(tags)
        stack["evidence"] = {k: v for k, v in sorted(self.evidence.items()) if k in tags}
        return stack


def detect_stack(target: Path, settings: dict | None = None) -> dict:
    settings = settings or load_config("settings")
    scan = settings.get("scan", {})
    target = Path(target)
    if not target.is_dir():
        raise NotADirectoryError(f"Pasta não encontrada: {target}")
    return StackDetector(target, scan.get("exclude_dirs", []), scan.get("max_files", 50000)).run()


def recommend_tools(stack: dict, tools_cfg: dict | None = None, policies: dict | None = None) -> list[dict]:
    """Seleciona do catálogo apenas as ferramentas pertinentes à tecnologia encontrada."""
    tools_cfg = tools_cfg or load_config("tools")
    policies = policies or load_config("policies")
    tags = set(stack.get("tags", []))
    out = []
    for name, cfg in tools_cfg.get("tools", {}).items():
        triggers = set(cfg.get("triggers", []))
        matched = sorted(triggers & tags)
        if "any" not in triggers and not matched:
            continue
        op = cfg["operation"]
        out.append({
            "tool": name,
            "category": cfg["category"],
            "operation": op,
            "approval": policies["operations"][op]["approval"],
            "implemented": bool(cfg.get("implemented")),
            "reason": "sempre recomendada" if "any" in triggers else "detectado: " + ", ".join(matched),
        })
    return out


def format_stack(stack: dict) -> str:
    lines = [f"Projeto: {stack['target']}", f"Arquivos analisados: {stack['files_scanned']}"
             + (" (limite atingido)" if stack["truncated"] else "")]
    labels = {"languages": "Linguagens", "frameworks": "Frameworks", "databases": "Bancos de dados",
              "infrastructure": "Infraestrutura", "cloud": "Cloud", "mobile": "Mobile", "api": "APIs",
              "dependencies": "Manifestos de dependências"}
    for key, label in labels.items():
        value = stack[key]
        if isinstance(value, dict):
            value = [f"{k} ({v})" for k, v in value.items()]
        lines.append(f"{label}: {', '.join(value) if value else '-'}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inventário tecnológico do Athos")
    parser.add_argument("target", type=Path)
    parser.add_argument("--json", action="store_true", help="saída em JSON")
    args = parser.parse_args(argv)
    stack = detect_stack(args.target)
    recs = recommend_tools(stack)
    if args.json:
        print(json.dumps({"stack": stack, "recommended_tools": recs}, indent=2, ensure_ascii=False))
    else:
        print(format_stack(stack))
        print("\nFerramentas recomendadas:")
        for r in recs:
            status = "disponível no engine" if r["implemented"] else "sem adaptador"
            print(f"  - {r['tool']:<13} {r['operation']:<16} aprovação={r['approval']:<9} {status} ({r['reason']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
