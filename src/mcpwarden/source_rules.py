"""Find source files and run the checks that fit each language."""
from __future__ import annotations

from pathlib import Path
from typing import Iterator

from . import capabilities
from .jsflow import JsProject
from .model import SECRET_PATTERNS, Finding, Tool, mask
from .pyflow import Project

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", "site-packages"}
PYTHON = {".py"}
SCRIPT = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx"}
MAX_BYTES = 2_000_000


def iter_files(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        parts = path.relative_to(root).parts
        if path.is_file() and not SKIP_DIRS.intersection(parts):
            yield path


def scan_path(root: Path) -> tuple[list[Finding], list[Tool], int, list[str]]:
    """Return findings, tools declared in the code, files scanned and files that failed."""
    findings: list[Finding] = []
    tools: list[Tool] = []
    errors: list[str] = []
    project, scripts = Project(), JsProject()
    count = 0
    for path in iter_files(root):
        suffix = path.suffix.lower()
        if suffix not in PYTHON | SCRIPT:
            continue
        label = path.name if root.is_file() else path.relative_to(root).as_posix()
        try:
            if path.stat().st_size > MAX_BYTES:
                errors.append(f"{label}: skipped, larger than {MAX_BYTES} bytes")
                continue
            text = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as error:
            errors.append(f"{label}: {error}")
            continue
        count += 1
        findings += find_secrets(text, label)
        if suffix in PYTHON:
            try:
                project.add(label, text)
            except (SyntaxError, ValueError, RecursionError) as error:
                errors.append(f"{label}: cannot parse: {error}")
        else:
            try:
                scripts.add(label, text)
            except RecursionError:
                errors.append(f"{label}: nested too deeply to analyse")
    effects: list[Finding] = []
    server = root.stem if root.is_file() else root.resolve().name
    try:
        findings += project.scan()
        for tool, function in project.tools(server):
            tools.append(tool)
            if function:
                effects += capabilities.check(project, tool, function)
        findings += scripts.scan()
        for item in scripts.tools(server):
            if item.tool.name:  # A low-level request handler has no definition of its own.
                tools.append(item.tool)
                effects += capabilities.check_effects(item.tool, scripts.effects(item))
    except RecursionError:
        errors.append(f"{root.name}: the code is nested too deeply to analyse")
    return findings + capabilities.group(effects), tools, count, errors


def find_secrets(text: str, label: str) -> list[Finding]:
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        for kind, pattern in SECRET_PATTERNS:
            match = pattern.search(line)
            if match:
                findings.append(Finding("SRC006", label, f"looks like a {kind}",
                                        mask(match.group(0)), number))
    return findings
