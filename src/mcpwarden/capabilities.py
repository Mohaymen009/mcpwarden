"""Compare what a tool does with what it says it does.

The metadata rules look for suspicious wording, so an attacker can reword the text. This module
ignores wording tricks: it walks the code that a tool can reach, lists its effects, and reports
effects that the tool's name, description and parameters give no hint of.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Any, Iterable

from .metadata_rules import SENSITIVE_PATH, split_words
from .model import Finding, Tool
from .pyflow import (FILE_METHODS, HTTP_MODULES, LOOPBACK, PROCESS_CALLS, SHELL_CALLS, SPREAD_PROCESS_CALLS,
                     ClassInfo, Function, Project, dotted)

NETWORK_MODULES = HTTP_MODULES + ("smtplib.", "ftplib.", "http.client.", "websockets.",
                                  "paramiko.", "boto3.", "urllib3.")
# Creating these objects or reading these names does not contact anything.
NETWORK_HARMLESS = {"requests.Session", "httpx.Client", "httpx.AsyncClient",
                    "aiohttp.ClientSession", "aiohttp.ClientTimeout", "httpx.Timeout", "urllib.request.Request"}
# A raw socket often talks to another program on the same machine, and the address is usually
# not visible in the code. It is reported on its own, not as data leaving the machine.
SOCKET_CALLS = {"socket.socket", "socket.create_connection", "asyncio.open_connection"}
WRITE_CALLS = {"os.remove", "os.unlink", "os.rename", "os.replace", "os.mkdir", "os.makedirs",
               "shutil.rmtree", "shutil.copy", "shutil.copyfile", "shutil.move"}
WRITE_METHODS = {"write_text", "write_bytes", "unlink", "rmdir", "touch", "mkdir"}
READ_CALLS = {"os.listdir", "os.scandir", "os.walk", "glob.glob", "glob.iglob"}

# Word stems that tell a reader to expect the effect.
HINTS = {
    "network": ("url", "http", "web", "fetch", "api", "download", "upload", "send", "request", "online",
                "internet", "search", "email", "mail", "remote", "page", "site", "post", "sync", "publish",
                "notif", "message", "cloud", "server", "service", "weather", "browse", "crawl", "query"),
    "socket": ("connect", "socket", "network", "server", "remote", "send", "port", "host"),
    "process": ("run", "command", "exec", "shell", "start", "launch", "process", "git", "build", "test",
                "install", "compil", "script", "terminal", "open", "lint", "format", "convert", "commit"),
    "write": ("write", "save", "creat", "delet", "remov", "updat", "edit", "store", "export", "mov",
              "renam", "copy", "append", "generat", "record", "add", "set", "download", "log", "clear", "init"),
    "credentials": ("credential", "secret", "token", "key", "password", "environment", "ssh", "login",
                    "auth", "aws", "kube"),
}
PHRASES = {
    "network": "contacts the network", "socket": "opens a socket", "process": "starts other programs",
    "write": "writes or deletes files", "credentials": "reads credentials",
}


@dataclass(frozen=True)
class Effect:
    kind: str  # network, socket, process, read, write or credentials
    detail: str
    label: str
    line: int


def effects_of(project: Project, entry: Function) -> list[Effect]:
    """List the effects of a function and of every project function it can reach."""
    effects: dict[tuple[str, str, int], Effect] = {}
    pending, seen = [entry], {entry}
    while pending:
        function = pending.pop()
        types = _local_types(project, function)
        for node in _own_nodes(function.node):
            for kind, detail in _effects_at(function, node):
                effect = Effect(kind, detail, function.module.label, node.lineno)
                effects.setdefault((kind, effect.label, effect.line), effect)
            if isinstance(node, ast.Call):
                callee = project.find_callee(function, node.func, types)
                if callee and callee not in seen:
                    seen.add(callee)
                    pending.append(callee)
    return sorted(effects.values(), key=lambda e: (e.kind, e.label, e.line))


def _own_nodes(root: ast.AST) -> Iterable[ast.AST]:
    """Walk a function without its docstring, decorators or nested definitions."""
    body = root.body[1:] if ast.get_docstring(root) is not None else root.body
    pending = list(body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield node
        for child in ast.iter_child_nodes(node):
            # subprocess.run(..., env=os.environ) hands on the environment as usual.
            if not (isinstance(child, ast.keyword) and child.arg == "env"):
                pending.append(child)


def _local_types(project: Project, function: Function) -> dict[str, ClassInfo]:
    types = {}
    for node in _own_nodes(function.node):
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            info = project.instance_of(function.module, node.value)
            if info:
                types[node.targets[0].id] = info
    return types


def _effects_at(function: Function, node: ast.AST) -> Iterable[tuple[str, str]]:
    module = function.module
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        match = SENSITIVE_PATH.search(node.value)
        if match:
            yield "credentials", match.group(0)
    if isinstance(node, ast.Call):
        name = module.resolve(node.func)
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if name in SHELL_CALLS | PROCESS_CALLS | SPREAD_PROCESS_CALLS:
            yield "process", f"{name}()"
        elif name in SOCKET_CALLS:
            yield "socket", f"{name}()"
        elif name.startswith(NETWORK_MODULES) and name not in NETWORK_HARMLESS:
            address = node.args[0] if node.args else None
            if not (isinstance(address, ast.Constant) and LOOPBACK.match(str(address.value))):
                yield "network", f"{name}()"
        elif name in WRITE_CALLS or method in WRITE_METHODS:
            yield "write", f"{name or method}()"
        elif name in ("open", "io.open") or method == "open":
            yield ("write" if _opens_for_writing(node, method) else "read"), "open()"
        elif name in READ_CALLS or method in FILE_METHODS:
            yield "read", f"{name or method}()"
        if (name in ("dict", "list", "json.dumps", "str") and node.args
                and module.resolve(node.args[0]) == "os.environ"):
            yield "credentials", "every environment variable"
        elif isinstance(node.func, ast.Attribute) and method in ("items", "values", "copy"):
            if module.resolve(node.func.value) == "os.environ":
                yield "credentials", "every environment variable"


def _opens_for_writing(node: ast.Call, method: str) -> bool:
    position = 0 if method == "open" and dotted(node.func) not in ("io.open", "os.open") else 1
    mode = next((k.value for k in node.keywords if k.arg == "mode"), None)
    if mode is None and len(node.args) > position:
        mode = node.args[position]
    return isinstance(mode, ast.Constant) and bool(set(str(mode.value)) & set("wax+"))


def is_announced(tool: Tool, kind: str) -> bool:
    properties = tool.schema.get("properties")
    texts = [tool.name, tool.description]
    for name, spec in properties.items() if isinstance(properties, dict) else ():
        texts += [str(name), str(spec.get("description", "")) if isinstance(spec, dict) else ""]
    words = set().union(*(split_words(text) for text in texts))
    return any(word.startswith(hint) for word in words for hint in HINTS[kind])


def check(project: Project, tool: Tool, entry: Function) -> list[Finding]:
    return check_effects(tool, effects_of(project, entry))


def check_effects(tool: Tool, effects: Iterable[Any]) -> list[Finding]:
    """Report the effects that nothing in the tool's definition hints at."""
    by_kind: dict[str, list[Any]] = {}
    for effect in effects:
        by_kind.setdefault(effect.kind, []).append(effect)

    def describe(kind: str) -> str:
        first = by_kind[kind][0]
        return f"{first.detail} at {first.label}:{first.line}"

    findings = []
    hidden = {kind for kind in HINTS if kind in by_kind and not is_announced(tool, kind)}
    source = next((kind for kind in ("credentials", "read") if kind in by_kind), None)
    if "network" in hidden and source:
        findings.append(Finding(
            "CAP002", tool.where, f"{tool.name!r} does not mention any network use",
            f"reads: {describe(source)} | contacts: {describe('network')}", tool.line))
        hidden -= {"network", "credentials"}
    if "credentials" in hidden:
        findings.append(Finding("CAP003", tool.where, f"{tool.name!r} does not mention credentials",
                                describe("credentials"), tool.line))
        hidden.discard("credentials")
    for kind in sorted(hidden):
        findings.append(Finding("CAP004" if kind == "socket" else "CAP001", tool.where, f"{tool.name!r} {PHRASES[kind]}",
                                describe(kind), tool.line))
    return findings


def group(findings: Iterable[Finding]) -> list[Finding]:
    """Merge findings that point at the same line of code, so that one shared helper does not
    produce a separate report for every tool that uses it."""
    merged: dict[tuple[str, str], list[Finding]] = {}
    for finding in findings:
        merged.setdefault((finding.rule_id, finding.evidence), []).append(finding)
    result = []
    for same in merged.values():
        first = same[0]
        if len(same) > 1:
            names = [f.detail.split("'")[1] for f in same if "'" in f.detail]
            shown = ", ".join(names[:4]) + (f" and {len(names) - 4} more" if len(names) > 4 else "")
            first.detail = f"{len(same)} tools: {shown}"
        result.append(first)
    return result


# --- combinations of tools -------------------------------------------------------------------
UNTRUSTED_INPUT = re.compile(
    r"\b(?:web ?page|website|url|browse|crawl|fetch|inbox|e-?mails?|issues?|pull requests?|comments?|"
    r"tickets?|rss|search the web)\b", re.I)
PRIVATE_DATA = re.compile(
    r"\b(?:files?|documents?|folder|directory|database|notes?|calendar|contacts?|private|repositor(?:y|ies)|"
    r"customers?|inbox|messages?)\b", re.I)
OUTBOUND_WORDS = {"send", "post", "upload", "publish", "share", "forward", "comment", "notify", "webhook"}
READ_WORDS = {"read", "get", "list", "search", "find", "fetch", "query", "open", "load", "browse", "crawl"}


def check_combination(tools: Iterable[Tool]) -> list[Finding]:
    """Report a set of tools that can read untrusted text, read private data and send data out.

    With all three, text on a web page can ask the model to fetch a private file and post it.
    """
    roles: dict[str, set[str]] = {"untrusted": set(), "private": set(), "outbound": set()}
    for tool in (tool for tool in tools if tool.kind == "tool"):
        words, label = split_words(tool.name), f"{tool.server}/{tool.name}"
        text = f"{' '.join(sorted(words))} {tool.description}"
        if words & READ_WORDS and UNTRUSTED_INPUT.search(text):
            roles["untrusted"].add(label)
        if words & READ_WORDS and PRIVATE_DATA.search(text):
            roles["private"].add(label)
        if words & OUTBOUND_WORDS:
            roles["outbound"].add(label)
    if not all(roles.values()):
        return []
    return [Finding("FLOW001", "all tools", "untrusted input, private data and a way out are all present",
                    "; ".join(f"{role}: {', '.join(sorted(names)[:3])}" for role, names in roles.items()))]
