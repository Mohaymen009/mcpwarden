"""Taint analysis for JavaScript and TypeScript MCP servers.

It uses the same idea and the same attack kinds as pyflow, but reads statements straight from
the token stream. It understands tool registration in the official SDK, zod schemas, imports
between files, helper functions, callbacks and the usual ways of checking a value.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Iterable, Iterator

from .jslex import Stream, tokenize
from .metadata_rules import SENSITIVE_PATH
from .model import Finding, Tool, shorten
from .pyflow import (CLEAN, FIXED_HOST, KINDS, LOOPBACK, OPTION_RISK, SHELLS, UNSEEN_CHECK, VOUCHING,
                     Env, Kinds, merge, ruled_out_by)

MAX_DEPTH = 15
SUFFIXES = (".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs", ".jsx")
KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return", "typeof", "await", "new",
            "with", "super", "do", "else", "in", "of", "instanceof", "as", "satisfies", "delete", "void"}

SANITIZERS: dict[str, Kinds] = {
    **dict.fromkeys(("Number", "parseInt", "parseFloat", "Boolean", "Number.parseInt",
                     "Number.parseFloat"), KINDS),
    "path.basename": frozenset({"path", "unresolved", "bare"}),
    "path.normalize": frozenset({"unresolved"}),
    "fs.realpath": frozenset({"unresolved"}),
    "fs.realpathSync": frozenset({"unresolved"}),
    "encodeURIComponent": frozenset({"url", "path", "bare"}),  # Not "shell": it keeps ' ( ) ! and *
}
BOOLEAN_METHODS = {"startsWith", "endsWith", "includes", "has", "test", "every", "some", "indexOf",
                   "isInteger", "isArray", "isAbsolute", "existsSync"}
MUTATORS = {"push", "unshift", "set", "add", "append"}

EXEC = {"child_process.exec", "child_process.execSync", "execa.execaCommand", "shelljs.exec"}
SPAWN = {"child_process.spawn", "child_process.spawnSync", "child_process.execFile",
         "child_process.execFileSync", "child_process.fork", "execa.execa", "execa"}
CODE = {"eval", "Function", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext", "vm.Script"}
FS_READ = {"readFile", "readFileSync", "createReadStream", "readdir", "readdirSync", "open", "openSync"}
FS_WRITE = {"writeFile", "writeFileSync", "appendFile", "appendFileSync", "createWriteStream", "unlink",
            "unlinkSync", "rm", "rmSync", "rmdir", "rename", "renameSync", "copyFile", "copyFileSync",
            "mkdir", "mkdirSync"}
HTTP_CALLS = {"fetch", "axios", "got", "undici.request", "undici.fetch", "node-fetch", "http.request",
              "http.get", "https.request", "https.get", "net.connect", "net.createConnection"}
HTTP_CLIENTS = {"axios", "got", "superagent", "ky"}
SQL_METHODS = {"query", "execute", "raw", "prepare", "run", "all"}
SQL_TEXT = re.compile(r"\b(?:select\b.*\bfrom|insert\s+into|update\b.*\bset|delete\s+from|drop\s+table)\b",
                      re.I | re.S)

Range = tuple[int, int]


@dataclass(eq=False)
class JsFunction:
    file: "JsFile"
    stream: Stream
    name: str
    params: list[tuple[str, str, int]]  # (local name, property or '', argument position)
    body: Range
    is_block: bool
    line: int


@dataclass(frozen=True)
class Effect:
    kind: str
    detail: str
    label: str
    line: int


@dataclass(frozen=True)
class Summary:
    returns: Kinds = CLEAN
    after: tuple[tuple[int, Kinds], ...] = ()
    effects: frozenset[Effect] = frozenset()


@dataclass(eq=False)
class JsTool:
    tool: Tool
    handler: JsFunction | None
    clean: dict[str, Kinds] = field(default_factory=dict)  # What the schema rules out per property.


class JsFile:
    def __init__(self, label: str, text: str):
        self.label = label
        self.lines = text.splitlines()
        self.stream = tokenize(text)
        self.aliases: dict[str, str] = {}
        self.functions: dict[str, JsFunction] = {}
        self.literals: dict[int, JsFunction] = {}  # Function literals by their first token.
        self.patterns: dict[str, str] = {}
        self._read_imports()
        self._read_functions()
        s = self.stream
        for i in range(len(s)):
            if s.text(i) == "=" and s.kind(i + 1) == "regex" and s.kind(i - 1) == "id":
                self.patterns[s.text(i - 1)] = s.tokens[i + 1].text

    # --- imports -----------------------------------------------------------------------------
    def _read_imports(self) -> None:
        s = self.stream
        for i in range(len(s)):
            if s.text(i) == "import" and s.text(i + 1) not in ("(", "."):
                end = next((k for k in range(i + 1, min(i + 200, len(s))) if s.kind(k) == "str"), None)
                if end is not None:
                    self._bind_names(i + 1, end, module_id(s.tokens[end].text), "as")
            elif s.text(i) == "=" and s.text(i + 1) == "require" and s.kind(i + 3) == "str":
                start = next((k for k in range(i, max(i - 60, -1), -1) if s.text(k) in ("const", "let", "var")), i)
                name = module_id(s.tokens[i + 3].text)
                if s.text(i + 5) == "." and s.kind(i + 6) == "id":
                    name += "." + s.text(i + 6)
                self._bind_names(start + 1, i, name, ":")
            elif s.text(i) == "=" and s.kind(i - 1) == "id":
                # const run = promisify(exec) or util.promisify(cp.exec)
                k = i + 1
                while s.kind(k) == "id" and s.text(k + 1) == ".":
                    k += 2
                if s.text(k) == "promisify" and s.text(k + 1) == "(":
                    self.aliases[s.text(i - 1)] = self.resolve(
                        "".join(t.text for t in s.tokens[k + 2:s.pairs.get(k + 1, k + 2)]))

    def _bind_names(self, start: int, end: int, module: str, rename: str) -> None:
        s, i = self.stream, start
        while i < end:
            if s.text(i) == "{":
                for a, b in s.split(i + 1, s.pairs.get(i, end), ","):
                    if s.text(a) == "type":
                        a += 1
                    local = s.text(b - 1) if s.text(a + 1) == rename else s.text(a)
                    if local:
                        self.aliases[local] = f"{module}.{s.text(a)}"
                i = s.after(i)
                continue
            if s.kind(i) == "id" and s.text(i) not in ("as", "from", "type"):
                self.aliases[s.text(i)] = module
            i += 1

    def resolve(self, path: str) -> str:
        head, dot, rest = path.partition(".")
        full = self.aliases.get(head, head) + dot + rest
        return re.sub(r"^fs(?:/promises|\.promises|-extra)\b", "fs", full).replace(".default.", ".")

    # --- functions ---------------------------------------------------------------------------
    def _read_functions(self, stream: Stream | None = None) -> None:
        s = stream or self.stream
        for i in range(len(s)):
            for inner in s.tokens[i].inner:
                self._read_functions(inner)
            text = s.text(i)
            if text == "function":
                k = i + 1 + (s.text(i + 1) == "*")
                name = s.text(k) if s.kind(k) == "id" else ""
                self._add(s, i, name, k + bool(name))
            elif text == "=>":
                self._add_arrow(s, i)
            elif (s.kind(i) == "id" and text not in KEYWORDS and s.text(i + 1) == "("
                    and s.text(i - 1) not in (".", "?.", "function", "new", "*")):
                close = s.pairs.get(i + 1)
                if close and (s.text(close + 1) == "{" or s.text(close + 1) == ":" and s.text(i - 1) in
                              ("{", "}", ";", "async", "public", "private", "static", "protected")):
                    self._add(s, i, text, i + 1)

    def _add(self, s: Stream, start: int, name: str, parens: int) -> None:
        close = s.pairs.get(parens)
        if s.text(parens) != "(" or close is None:
            return
        body = close + 1
        if s.text(body) == ":":  # Skip a TypeScript return type, which may contain braces.
            body += 1
            while body < len(s) and not (s.text(body) == "{" and s.text(body - 1) not in (":", "<", "|", "&", ",")):
                if s.text(body) in (";", "=>"):
                    return
                body = s.after(body)
        if s.text(body) == "{" and body in s.pairs:
            self._store(s, start, name, self._params(s, parens + 1, close), (body + 1, s.pairs[body]), True)

    def _add_arrow(self, s: Stream, arrow: int) -> None:
        k = arrow - 1
        if s.text(k) == ")":
            opening = s.opening.get(k)
        else:  # Either a single name, or a return type: (a): Promise<string> =>
            opening = None if s.kind(k) == "id" and s.text(k - 1) not in (":", ">", "|", ".") else next(
                (s.opening[b] for b in range(arrow - 1, max(arrow - 40, 0), -1)
                 if s.text(b) == ")" and s.text(b + 1) == ":" and b in s.opening), None)
        if opening is None:
            if s.kind(k) != "id":
                return
            start, params = k, [(s.text(k), "", 0)]
        else:
            start, params = opening, self._params(s, opening + 1, s.pairs[opening])
        if s.text(start - 1) == "async":
            start -= 1
        name = s.text(start - 2) if s.text(start - 1) == "=" and s.kind(start - 2) == "id" else ""
        if s.text(arrow + 1) == "{" and arrow + 1 in s.pairs:
            self._store(s, start, name, params, (arrow + 2, s.pairs[arrow + 1]), True)
        else:
            end = arrow + 1
            while end < len(s) and s.text(end) not in (",", ";", ")", "]", "}"):
                end = s.after(end)
            self._store(s, start, name, params, (arrow + 1, end), False)

    def _store(self, s: Stream, start: int, name: str, params: list, body: Range, is_block: bool) -> None:
        function = JsFunction(self, s, name or "callback", params, body, is_block, s.tokens[start].line)
        self.literals.setdefault(id(s.tokens[start]), function)
        if name:
            self.functions.setdefault(name, function)

    @staticmethod
    def _params(s: Stream, start: int, end: int) -> list[tuple[str, str, int]]:
        found = []
        for position, (a, b) in enumerate(s.split(start, end, ",")):
            while s.text(a) in ("...", "public", "private", "readonly"):
                a += 1
            if s.text(a) == "{":
                for x, y in s.split(a + 1, s.pairs.get(a, b), ","):
                    if s.text(x) == "...":
                        found.append((s.text(x + 1), "", position))
                    elif s.text(x + 1) == ":" and s.kind(x + 2) == "id":
                        found.append((s.text(x + 2), key_at(s, x), position))
                    elif s.kind(x) == "id":
                        found.append((s.text(x), s.text(x), position))
            elif s.kind(a) == "id":
                found.append((s.text(a), "", position))
        return found


def module_id(name: str) -> str:
    return name.removeprefix("node:")


def key_at(s: Stream, i: int) -> str:
    return s.tokens[i].text if s.kind(i) in ("id", "str") else ""


def constant_text(s: Stream, start: int, end: int) -> str | None:
    """The value of 'a' + "b" + `c`, or None when it is not constant."""
    parts = []
    for a, b in s.split(start, end, "+"):
        if b - a != 1:
            return None
        token = s.tokens[a]
        if token.kind == "str":
            parts.append(token.text)
        elif token.kind == "tmpl" and not token.inner:
            parts.append(token.chunks[0])
        else:
            return None
    return "".join(parts) if parts else None


def object_fields(s: Stream, opening: int) -> dict[str, Range]:
    fields = {}
    if s.text(opening) == "{" and opening in s.pairs:
        for a, b in s.split(opening + 1, s.pairs[opening], ","):
            if s.text(a + 1) == ":":
                fields[key_at(s, a)] = (a + 2, b)
            elif b - a == 1:
                fields[key_at(s, a)] = (a, b)
            elif s.text(a + 1) == "(" or s.text(a) == "async":
                fields[s.text(a + 1) if s.text(a) == "async" else s.text(a)] = (a, b)
    return fields


class JsProject:
    def __init__(self) -> None:
        self.files: dict[str, JsFile] = {}
        self.findings: dict[tuple[str, str, int], Finding] = {}
        self.cache: dict[tuple, Summary] = {}
        self._tools: list[JsTool] | None = None

    def add(self, label: str, text: str) -> None:
        self.files[label] = JsFile(label, text)

    def find_function(self, file: JsFile, path: str) -> JsFunction | None:
        if path in file.functions:
            return file.functions[path]
        full = file.aliases.get(path.partition(".")[0], "")
        if not full.startswith("."):
            return None
        name = path.rpartition(".")[2]
        spec = full.removesuffix("." + name) if full.endswith("." + name) else full
        if "." in path:
            spec = full
        else:
            spec, _, name = full.rpartition(".")
        base = posixpath.normpath(posixpath.join(posixpath.dirname(file.label), spec))
        stem = re.sub(r"\.(?:[mc]?[jt]s|[jt]sx)$", "", base)
        for suffix in SUFFIXES:
            for candidate in (stem + suffix, f"{stem}/index{suffix}"):
                if candidate in self.files:
                    return self.files[candidate].functions.get(name)
        return None

    # --- tool registration -------------------------------------------------------------------
    def tools(self, server: str = "") -> list[JsTool]:
        if self._tools is None:
            self._tools = [t for file in self.files.values() for t in self._tools_in(file)]
        for item in self._tools:
            item.tool.server = server or item.tool.server
        return self._tools

    def _tools_in(self, file: JsFile) -> Iterator[JsTool]:
        s = file.stream
        for i in range(len(s)):
            if s.text(i) == "(" and s.text(i - 2) in (".", "?.") and i in s.pairs:
                args = s.split(i + 1, s.pairs[i], ",")
                method = s.text(i - 1)
                if method in ("tool", "registerTool") and len(args) >= 2:
                    yield from self._registered(file, args, method == "registerTool")
                elif method == "addTool" and args and s.text(args[0][0]) == "{":
                    fields = object_fields(s, args[0][0])
                    yield from self._described(file, fields, fields.get("execute") or fields.get("handler"))
                elif method == "setRequestHandler" and len(args) == 2 and (
                        "CallTool" in s.text(args[0][0]) or constant_text(s, *args[0]) == "tools/call"):
                    handler = self._handler(file, args[1])
                    if handler:
                        yield JsTool(Tool("", "", location=file.label, line=handler.line), handler)
            elif s.text(i) == "{" and s.text(i - 1) in ("[", ",", "=", "return", "("):
                # Low-level servers list tools as objects with a name and an inputSchema. Others
                # pass name, schema and handler to a helper such as defineTool({...}).
                fields = object_fields(s, i)
                body = fields.get("handler") or fields.get("execute")
                if "name" not in fields or s.text(i - 2) in ("addTool", "registerTool"):
                    continue
                if body and "description" in fields:
                    yield from self._described(file, fields, body)
                elif "inputSchema" in fields and s.text(i - 1) != "(":
                    yield from self._described(file, fields, None)

    def _registered(self, file: JsFile, args: list[Range], has_config: bool) -> Iterator[JsTool]:
        s = file.stream
        name = constant_text(s, *args[0])
        handler = self._handler(file, args[-1])
        if name is None or handler is None:
            return
        fields: dict[str, Range] = {}
        if has_config:
            fields = object_fields(s, args[1][0])
        else:
            for a, b in args[1:-1]:
                if constant_text(s, a, b) is not None:
                    fields["description"] = (a, b)
                elif s.text(a) == "{" and "inputSchema" not in fields:
                    fields["inputSchema"] = (a, b)
        yield self._build(file, name, fields, handler, s.tokens[args[0][0]].line)

    def _described(self, file: JsFile, fields: dict[str, Range], body: Range | None) -> Iterator[JsTool]:
        name = constant_text(file.stream, *fields["name"]) if "name" in fields else None
        if name:
            yield self._build(file, name, fields, self._handler(file, body) if body else None,
                              file.stream.tokens[fields["name"][0]].line)

    def _handler(self, file: JsFile, where: Range) -> JsFunction | None:
        s, (a, b) = file.stream, where
        if id(s.tokens[a]) in file.literals:
            return file.literals[id(s.tokens[a])]
        if s.text(a) == "async" and id(s.tokens[a + 1]) in file.literals:
            return file.literals[id(s.tokens[a + 1])]
        return self.find_function(file, "".join(t.text for t in s.tokens[a:b])) if s.kind(a) == "id" else None

    def _build(self, file: JsFile, name: str, fields: dict[str, Range], handler: JsFunction | None,
               line: int) -> JsTool:
        s = file.stream
        description = constant_text(s, *fields["description"]) if "description" in fields else None
        properties, clean = {}, {}
        start = (fields.get("inputSchema") or fields.get("parameters") or fields.get("schema") or (0, 0))[0]
        if s.text(start) == "z" and s.text(start + 2) == "object":  # z.object({...})
            start += 4
        for key, (a, b) in object_fields(s, start).items():
            properties[key], clean[key] = read_zod(s, a, b)
        annotations = {}
        for key, (a, b) in object_fields(s, fields["annotations"][0]).items() if "annotations" in fields else ():
            if b - a == 1 and s.text(a) in ("true", "false"):
                annotations[key] = s.text(a) == "true"
        return JsTool(Tool("", name, description or "", {"type": "object", "properties": properties},
                           annotations, location=file.label, line=line), handler, clean)

    # --- running the analysis ----------------------------------------------------------------
    def scan(self) -> list[Finding]:
        for item in self.tools():
            if item.handler:
                untrusted = {}
                for local, key, position in item.handler.params:
                    if position == 0:
                        untrusted[local] = KINDS - item.clean.get(key, CLEAN)
                        if not key:  # async (args) => ... args.name, or request.params.name
                            untrusted.update({f"{local}.{prefix}{k}": KINDS - v
                                              for k, v in item.clean.items() if v
                                              for prefix in ("", "params.")})
                self.analyse(item.handler, untrusted, [item.tool.name or item.handler.name])
        for file in self.files.values():
            s = file.stream
            for i in range(len(s)):
                if s.text(i) == "listen" and s.text(i + 1) == "(":
                    if any(s.kind(a) == "str" and s.tokens[a].text in ("0.0.0.0", "::") and b - a == 1
                           for a, b in s.split(i + 2, s.pairs.get(i + 1, i + 2), ",")):
                        self.report("SRC008", file, s.tokens[i].line, "listen() uses every interface", [])
        return sorted(self.findings.values(), key=lambda f: (f.location, f.line or 0, f.rule_id))

    def effects(self, item: JsTool) -> list[Effect]:
        if item.handler is None:
            return []
        summary = self.analyse(item.handler, {}, [item.tool.name])
        return sorted(summary.effects, key=lambda e: (e.kind, e.label, e.line))

    def analyse(self, function: JsFunction, untrusted: Env, trace: list[str]) -> Summary:
        key = (id(function), frozenset(untrusted.items()))
        if key in self.cache:
            return self.cache[key]
        self.cache[key] = Summary()
        if len(trace) > MAX_DEPTH:
            return self.cache[key]
        scan = JsScan(self, function.file, function.stream, dict(untrusted), trace)
        scan.enter(function)
        left = merge(scan.exits) if scan.exits else untrusted
        after = {position: left.get(local, CLEAN) for local, key_, position in function.params
                 if not key_ and local not in scan.rebound}
        self.cache[key] = Summary(scan.returns, tuple(after.items()), frozenset(scan.effects))
        return self.cache[key]

    def report(self, rule: str, file: JsFile, line: int, detail: str, trace: list[str],
               confident: bool = True) -> None:
        text = file.lines[line - 1] if line <= len(file.lines) else ""
        known = self.findings.get((rule, file.label, line))
        if known is None or confident and not known.confident:
            self.findings[rule, file.label, line] = Finding(
                rule, file.label, detail if confident else detail + UNSEEN_CHECK, shorten(text), line,
                list(trace), confident)


def read_zod(s: Stream, start: int, end: int) -> tuple[dict[str, str], Kinds]:
    """Read a zod type: its description, and the attacks that its type makes impossible."""
    spec: dict[str, str] = {}
    clean = CLEAN
    if s.kind(start) == "id" and s.text(start + 1) == "." and s.text(start + 2) in (
            "number", "boolean", "enum", "literal", "nativeEnum", "date", "bigint", "uuid", "int"):
        clean = KINDS
    i = start
    while i < end:
        if s.text(i) == "." and s.text(i + 2) == "(":
            method, (a, b) = s.text(i + 1), (i + 3, s.pairs.get(i + 2, i + 3))
            if method == "describe":
                spec["description"] = constant_text(s, a, b) or ""
            elif method == "uuid":
                clean = KINDS
            elif method == "regex" and s.kind(a) == "regex":
                clean |= ruled_out_by(s.tokens[a].text, whole=False)
        i = s.after(i)
    return spec, clean


Facts = list[tuple[str, Kinds]]


class JsScan:
    """Follow untrusted values through one function."""

    def __init__(self, project: JsProject, file: JsFile, stream: Stream, env: Env, trace: list[str]):
        self.project, self.file, self.s = project, file, stream
        self.env, self.trace = env, trace
        self.returns: Kinds = CLEAN
        self.exits: list[Env] = []
        self.effects: set[Effect] = set()
        self.rebound: set[str] = set()
        self.derived: dict[str, set[str]] = {}
        self.relative: dict[str, str] = {}
        self.sql: set[str] = set()
        self.weak_check = False

    def enter(self, function: JsFunction) -> None:
        if function.is_block:
            if not self.block(*function.body):
                self.exits.append(dict(self.env))
        else:
            self.returns |= self.value(*function.body)
            self.exits.append(dict(self.env))

    # --- statements --------------------------------------------------------------------------
    def block(self, start: int, end: int) -> bool:
        """Run statements in order. Returns True when the end cannot be reached."""
        i = start
        while i < end:
            i, ended = self._statement(i, end)
            if ended:
                return True
        return False

    def _statement(self, i: int, end: int) -> tuple[int, bool]:
        s, text = self.s, self.s.text(i)
        if text in (";", "}", ","):
            return i + 1, False
        if text == "{":
            return s.after(i), self.block(i + 1, s.pairs.get(i, end))
        if text == "if" and s.text(i + 1) == "(":
            return self._if(i, end)
        if text in ("for", "while") and "(" in (s.text(i + 1), s.text(i + 2)):
            return self._loop(i, end)
        if text == "do":
            return self._body(i + 1, end)[0], False
        if text == "try":
            return self._try(i, end)
        if text == "switch" and s.text(i + 1) == "(":
            return self._switch(i, end)
        if text in ("function", "class", "interface", "import") or (
                text == "async" and s.text(i + 1) == "function"):
            opening = s.find(i, end, "{")
            return (s.after(opening) if opening >= 0 else self._end(i, end)), False
        stop = self._end(i, end)
        if text in ("return", "throw"):
            kinds = self.value(i + 1, stop)
            if text == "return":
                self.returns |= kinds
                self.exits.append(dict(self.env))
            return stop, True
        if text in ("break", "continue"):
            return stop, True
        if text in ("const", "let", "var"):
            for a, b in s.split(i + 1, stop, ","):
                equals = s.find(a, b, "=")
                if equals > 0:
                    self._bind(a, equals, equals + 1, b)
            return stop, False
        equals = s.find(i, stop, "=", "+=", "??=", "||=")
        if equals > i:
            self._bind(i, equals, equals + 1, stop, keep=s.text(equals) != "=")
        else:
            self.value(i, stop)
        return stop, False

    def _end(self, i: int, end: int) -> int:
        """Find the end of a statement, including one that a line break ends."""
        s, k = self.s, self.s.after(i)
        while k < end and s.text(k) != ";":
            previous, current = s.tokens[k - 1], s.tokens[k]
            if current.line > (previous.end_line or previous.line):
                closed = previous.kind != "punct" and previous.text not in KEYWORDS or previous.text in (")", "]", "}")
                starts = current.kind in ("num", "str") or current.text == "{" or (
                    current.kind == "id" and current.text not in ("in", "of", "instanceof", "as", "satisfies"))
                if closed and starts:
                    return k
            k = s.after(k)
        return min(k, end)

    def _body(self, i: int, end: int) -> tuple[int, bool]:
        """Run a block or the single statement after if, else or for."""
        if self.s.text(i) == "{":
            return self.s.after(i), self.block(i + 1, self.s.pairs.get(i, end))
        return self._statement(i, end)

    def _if(self, i: int, end: int) -> tuple[int, bool]:
        s, close = self.s, self.s.pairs.get(i + 1, end)
        self.value(i + 2, close)
        when_true, when_false = self._facts(i + 2, close)
        before = dict(self.env)
        self._apply(when_true)
        k, ended_true = self._body(close + 1, end)
        after_true = self.env
        self.env = dict(before)
        self._apply(when_false)
        ended_false = False
        if s.text(k) == ";" and s.text(k + 1) == "else":
            k += 1
        if s.text(k) == "else":
            k, ended_false = self._body(k + 1, end)
        paths = [e for e, ended in ((after_true, ended_true), (self.env, ended_false)) if not ended]
        self.env = merge(paths or [after_true, self.env])
        return k, not paths

    def _loop(self, i: int, end: int) -> tuple[int, bool]:
        s = self.s
        opening = i + 1 if s.text(i + 1) == "(" else i + 2
        close = s.pairs.get(opening, end)
        before, k = dict(self.env), close + 1
        split = s.find(opening + 1, close, "of", "in")
        for _ in range(2):
            if split > 0:
                self._bind(opening + 1, split, split + 1, close)
            else:
                self.block(opening + 1, close)
            k, _ = self._body(close + 1, end)
            self.env = merge([before, self.env])
        return k, False

    def _try(self, i: int, end: int) -> tuple[int, bool]:
        s, before = self.s, dict(self.env)
        k, ended = self._body(i + 1, end)
        reachable, after = [] if ended else [self.env], self.env
        if s.text(k) == "catch":
            k += 1
            if s.text(k) == "(":
                k = s.after(k)
            self.env = merge([before, after])
            k, ended = self._body(k, end)
            if not ended:
                reachable.append(self.env)
        self.env = merge(reachable or [before, after])
        if s.text(k) == "finally":
            k, ended = self._body(k + 1, end)
            if ended:
                return k, True
        return k, not reachable

    def _switch(self, i: int, end: int) -> tuple[int, bool]:
        s, close = self.s, self.s.pairs.get(i + 1, end)
        self.value(i + 2, close)
        opening = close + 1
        stop = s.pairs.get(opening, end)
        before, paths, k = dict(self.env), [dict(self.env)], opening + 1
        while k < stop:
            colon = s.find(k, stop, ":")
            if s.text(k) not in ("case", "default") or colon < 0:
                k = s.after(k)
                continue
            following = colon + 1
            while following < stop and s.text(following) not in ("case", "default"):
                following = s.after(following)
            self.env = dict(before)
            self.block(colon + 1, following)
            paths.append(self.env)
            k = following
        self.env = merge(paths)
        return s.after(opening), False

    def _bind(self, a: int, b: int, start: int, end: int, keep: bool = False) -> None:
        """Assign the value of one range to the target in another."""
        s, kinds = self.s, self.value(start, end)
        if s.text(a) in ("const", "let", "var"):
            a += 1
        if s.text(a) in ("{", "["):
            for local, _, _ in JsFile._params(s, a, b) if s.text(a) == "{" else ():
                self._set(local, kinds)
            for x, _ in s.split(a + 1, s.pairs.get(a, b), ",") if s.text(a) == "[" else ():
                self._set(s.text(x), kinds)
            return
        path, stop = self._path(a, b)
        if not path:
            return
        if stop < b and s.text(stop) == "[" or keep:
            kinds |= self.env.get(path, CLEAN)
        if "." in path and kinds:
            base = path.partition(".")[0]
            self.env[base] = self.env.get(base, CLEAN) | kinds
        self._set(path, kinds)
        self.derived[path] = set()
        for name in self._names(start, end):
            self.derived[path] |= {name} | self.derived.get(name, set())
        call, after = self._path(start, end)
        if self.file.resolve(call) == "path.relative" and s.text(after) == "(":
            args = s.split(after + 1, s.pairs.get(after, end), ",")
            if len(args) == 2:
                self.relative[path] = self._path(*args[1])[0]
        if any(SQL_TEXT.search(" ".join(t.chunks) or t.text) for t in s.tokens[start:end]
               if t.kind in ("str", "tmpl")):
            self.sql.add(path)

    def _set(self, name: str, kinds: Kinds) -> None:
        if name:
            for key in [k for k in self.env if k.startswith(name + ".")]:
                del self.env[key]
            self.env[name] = kinds
            self.rebound.add(name)

    # --- expressions -------------------------------------------------------------------------
    def _path(self, i: int, end: int) -> tuple[str, int]:
        """Read a.b.c and return it with the position after it."""
        s, parts = self.s, []
        while i < end and s.text(i) in ("await", "new"):
            i += 1
        while i < end and s.kind(i) == "id" and s.text(i) not in KEYWORDS:
            parts.append(s.text(i))
            i += 1
            if s.text(i) == "!" and s.text(i + 1) == ".":
                i += 1
            if s.text(i) not in (".", "?.") or s.kind(i + 1) != "id":
                break
            i += 1
        return ".".join(parts), i

    def _names(self, start: int, end: int) -> set[str]:
        """Variables read in a range, as paths that the environment knows."""
        found, i = set(), start
        while i < end:
            if self.s.kind(i) == "id" and self.s.text(i - 1) not in (".", "?."):
                path, _ = self._path(i, end)
                while path and path not in self.env:
                    path = path.rpartition(".")[0]
                if path:
                    found.add(path)
            i += 1
        return found

    def _lookup(self, path: str) -> Kinds:
        while path:
            if path in self.env:
                return self.env[path]
            path = path.rpartition(".")[0]
        return CLEAN

    def value(self, start: int, end: int, receiver: Kinds = CLEAN) -> Kinds:
        """Evaluate an expression: check its calls and return what it can still cause.

        A callback in the expression gets the receiver: items.map(x => ...) passes items to x.
        """
        s, result, i = self.s, CLEAN, start
        joined = False  # Something trusted comes before the untrusted part.
        while i < end:
            token = s.tokens[i]
            literal = self.file.literals.get(id(token))
            if literal is not None and literal.stream is s and (literal.body[0] > i):
                self._callback(literal, result | receiver)
                i = literal.body[1] + (1 if literal.is_block else 0)
                continue
            if token.kind == "tmpl":
                parts = [self._nested(inner) for inner in token.inner]
                kinds = CLEAN.union(*parts)
                trusted_start = bool(token.chunks[0]) or bool(parts) and not parts[0]
                joined = joined or trusted_start and not result
                result |= kinds
                i += 1
            elif token.kind == "str":
                match = SENSITIVE_PATH.search(token.text)
                if match:
                    self._effect("credentials", match.group(0), token.line)
                joined = joined or not result and s.text(i + 1) == "+"
                i += 1
            elif token.kind == "id" and token.text not in KEYWORDS:
                if s.text(i + 1) == ":" and s.text(i - 1) in ("{", ","):
                    i += 2  # The key of an object.
                    continue
                kinds, i = self._chain(i, end)
                if not kinds and not result and s.text(i) == "+":
                    joined = True
                result |= kinds
            elif token.kind == "punct" and token.text in ("(", "[", "{") and i in s.pairs:
                result |= self.value(i + 1, s.pairs[i])
                i = s.after(i)
            elif token.kind == "punct" and token.text in (".", "?.") and s.kind(i + 1) == "id":
                # A method of something without a name: /a/.exec(x) or (await y).text()
                kinds, i = self._tail("()", result, i, end)
                result |= kinds
            else:
                i += 1
        if s.find(start, end, "===", "!==", "==", "!=", "<=", ">=", "instanceof") >= 0 and s.find(start, end, "?") < 0:
            return CLEAN
        if s.text(start) == "!":
            return CLEAN
        return result - {"bare"} if joined else result

    def _nested(self, stream: Stream) -> Kinds:
        outer, self.s = self.s, stream
        try:
            return self.value(0, len(stream))
        finally:
            self.s = outer

    def _callback(self, function: JsFunction, received: Kinds) -> None:
        """Run items.map(x => ...) in place, with x as untrusted as items."""
        saved, returns, exits = dict(self.env), self.returns, len(self.exits)
        for local, _, _ in function.params:
            self.env[local] = received
        self.enter(function)
        self.env = merge([saved, {k: v for k, v in self.env.items() if k in saved}])
        self.returns = returns
        del self.exits[exits:]

    def _chain(self, i: int, end: int) -> tuple[Kinds, int]:
        """Evaluate name.name(args)[index]... from left to right."""
        s, line = self.s, self.s.tokens[i].line
        path, i = self._path(i, end)
        kinds = self._lookup(path)
        if path == "process.env" and s.text(i) not in (".", "[", "?.") and s.text(i - 4) == "(":
            self._effect("credentials", "every environment variable", line)
        return self._tail(path, kinds, i, end)

    def _tail(self, path: str, kinds: Kinds, i: int, end: int) -> tuple[Kinds, int]:
        s = self.s
        while i < end:
            text = s.text(i)
            if text == "<":  # Type arguments: call<Type>(x)
                close = next((k for k in range(i + 1, min(i + 14, end)) if s.text(k) == ">"), None)
                if close is None or s.text(close + 1) != "(":
                    break
                i = close + 1
            elif text == "(" and i in s.pairs:
                args = s.split(i + 1, s.pairs[i], ",")
                kinds = self._call(path, kinds, args, s.tokens[i].line)
                path, i = path + "()", s.after(i)
            elif text == "[" and i in s.pairs:
                self.value(i + 1, s.pairs[i])
                i = s.after(i)
            elif text in (".", "?.") and s.kind(i + 1) == "id":
                path, i = f"{path}.{s.text(i + 1)}", i + 2
            elif text == "?." and s.text(i + 1) in ("(", "["):
                i += 1
            elif text == "!" and s.text(i + 1) in (".", ")", ",", "[", ";"):
                i += 1
            elif s.kind(i) == "tmpl":  # A tag such as sql`...` or $`...` escapes the values itself.
                for inner in s.tokens[i].inner:
                    self._nested(inner)
                return CLEAN, i + 1
            else:
                break
        return kinds, i

    def _call(self, path: str, receiver: Kinds, args: list[Range], line: int) -> Kinds:
        kinds = [self.value(a, b, receiver) for a, b in args]
        every = CLEAN.union(*kinds)
        full = self.file.resolve(path)
        method = path.rpartition(".")[2] if "." in path else ""
        self._check(full, method, args, kinds, line)
        callee = self.project.find_function(self.file, path.removeprefix("this."))
        if callee is not None:
            return self._enter_function(callee, args, kinds)
        if full in SANITIZERS:
            return every - SANITIZERS[full]
        if VOUCHING.search(re.sub(r"([a-z])([A-Z])", r"\1_\2", full.rpartition(".")[2])):
            every -= {"unvouched"}
            for a, b in args:
                name, stop = self._path(a, b)
                if stop == b and self._lookup(name):
                    self.env[name] = self._lookup(name) - {"unvouched"}
        if full in ("path.join", "path.resolve") and args:
            if full == "path.resolve":
                every -= {"unresolved"}
            return every if kinds[0] or len(args) == 1 else every - {"bare"}
        if method in BOOLEAN_METHODS:
            return CLEAN
        base = path.rpartition(".")[0]
        if method in MUTATORS and base and "(" not in base:
            self.env[base] = self.env.get(base, CLEAN) | every
        if method == "get" and base:
            return receiver
        return receiver | every

    def _enter_function(self, callee: JsFunction, args: list[Range], kinds: list[Kinds]) -> Kinds:
        passed: Env = {}
        for local, key, position in callee.params:
            if position < len(args):
                passed[local] = kinds[position]
                path = self._path(*args[position])[0]
                if path and key:
                    passed[local] = self._lookup(f"{path}.{key}")
        summary = self.project.analyse(
            callee, {k: v for k, v in passed.items() if v}, self.trace + [callee.name])
        self.effects |= summary.effects
        for position, left in summary.after:
            if position < len(args):
                path, stop = self._path(*args[position])
                if stop == args[position][1] and self._lookup(path):
                    self.env[path] = self._lookup(path) & left
        return summary.returns

    # --- what a condition proves -------------------------------------------------------------
    def _facts(self, start: int, end: int) -> tuple[Facts, Facts]:
        """Return the facts that hold when the test is true, and when it is false."""
        s = self.s
        if s.text(start) == "(" and s.pairs.get(start) == end - 1:
            return self._facts(start + 1, end - 1)
        for operator in ("||", "&&"):
            parts = s.split(start, end, operator)
            if len(parts) > 1:
                facts = [self._facts(a, b) for a, b in parts]
                if operator == "&&":
                    return [f for true, _ in facts for f in true], []
                return [], [f for _, false in facts for f in false]
        if s.text(start) == "!":
            when_true, when_false = self._facts(start + 1, end)
            return when_false, when_true
        equals = s.find(start, end, "===", "==", "!==", "!=")
        if equals > 0:
            path, stop = self._path(start, equals)
            constant = equals + 2 == end and s.kind(equals + 1) in ("str", "num")
            fact = self._member(path) if constant and stop == equals else []
            return (fact, []) if s.text(equals) in ("===", "==") else ([], fact)
        return self._call_facts(start, end)

    def _member(self, path: str) -> Facts:
        """The value is one of a trusted set. url.hostname also vouches for url itself."""
        facts: Facts = []
        if path.rpartition(".")[2] in ("hostname", "host", "origin"):
            base = path.rpartition(".")[0]
            facts += [(name, frozenset({"url"})) for name in {base} | self.derived.get(base, set())]
        elif self._lookup(path):
            facts.append((path, KINDS))
        return facts + [(name, frozenset({"url"})) for name in self.derived.get(path, set())]

    def _call_facts(self, start: int, end: int) -> tuple[Facts, Facts]:
        s = self.s
        if s.kind(start) == "regex" and s.text(start + 2) == "test":
            path, opening, pattern = "", start + 3, s.tokens[start].text
        else:
            path, opening = self._path(start, end)
            pattern = None
        if s.text(opening) != "(" or s.pairs.get(opening) != end - 1:
            return [], []
        args = s.split(opening + 1, end - 1, ",")
        subject, _, method = path.rpartition(".")
        first, stop = self._path(*args[0]) if args else ("", 0)
        whole = bool(args) and stop == args[0][1]
        if pattern is not None or method == "test":
            pattern = pattern if pattern is not None else self.file.patterns.get(subject)
            removed = ruled_out_by(pattern, whole=False) if pattern else CLEAN
            return ([(first, removed)] if whole and removed else []), []
        if method in ("includes", "has") and not self._lookup(subject):
            return (self._member(first) if whole else self._url_host(*args[0])), []
        if path == "Number.isInteger":
            return [(first, KINDS)], []
        if method == "startsWith" and args:
            text = constant_text(s, *args[0])
            if text == "-":
                return [], [(subject, frozenset({"option"}))]
            if text is not None and text.startswith("..") and subject in self.relative:
                return [], self._contained(self.relative[subject])
            last = s.tokens[args[0][1] - 1]
            if last.text == "sep" or (last.kind in ("str", "tmpl") and (last.chunks or (last.text,))[-1][-1:] in ("/", "\\")):
                return self._contained(subject), []
        callee = self.project.find_function(self.file, path)
        if callee and args:
            return self._predicate(callee, first if whole else "")
        return [], []

    def _url_host(self, a: int, b: int) -> Facts:
        """ALLOWED.has(new URL(x).hostname) vouches for the host of x."""
        s = self.s
        if s.text(a) == "new" and s.text(a + 1) == "URL" and s.text(a + 2) == "(":
            close = s.pairs.get(a + 2, b)
            path, stop = self._path(a + 3, close)
            if stop == close and s.text(close + 1) == "." and s.text(close + 2) in ("hostname", "host", "origin"):
                return [(path, frozenset({"url"}))]
        return []

    def _predicate(self, callee: JsFunction, argument: str) -> tuple[Facts, Facts]:
        """Read 'const ok = (x) => ALLOWED.has(x)' as if its test were written inline."""
        start, end = callee.body
        if callee.is_block and callee.stream.text(start) == "return":
            start, end = start + 1, end - (callee.stream.text(end - 1) == ";")
        elif callee.is_block:
            return [], []
        if not argument or not callee.params or callee.params[0][1]:
            return [], []
        local = callee.params[0][0]
        inner = JsScan(self.project, callee.file, callee.stream, {local: self._lookup(argument)}, self.trace)
        return tuple([(argument, removed) for name, removed in facts if name == local]
                     for facts in inner._facts(start, end))

    def _contained(self, path: str) -> Facts:
        if "unresolved" in self._lookup(path):
            self.weak_check = True
            return []
        return [(path, frozenset({"path", "unresolved", "bare"}))] + [
            (name, frozenset({"path"})) for name in self.derived.get(path, set())]

    def _apply(self, facts: Iterable[tuple[str, Kinds]]) -> None:
        for path, removed in facts:
            if path:
                self.env[path] = self._lookup(path) - removed

    # --- dangerous calls ---------------------------------------------------------------------
    def _effect(self, kind: str, detail: str, line: int) -> None:
        self.effects.add(Effect(kind, detail, self.file.label, line))

    def _check(self, full: str, method: str, args: list[Range], kinds: list[Kinds], line: int) -> None:
        first = kinds[0] if kinds else CLEAN

        def report(rule: str, detail: str) -> None:
            confident = any("unvouched" in k for k in kinds)
            self.project.report(rule, self.file, line, detail, self.trace, confident)

        if full in EXEC:
            self._effect("process", f"{full}()", line)
            if "shell" in first:
                report("SRC001", f"{full}() runs tool input in a shell")
        elif full in SPAWN:
            self._effect("process", f"{full}()", line)
            self._check_spawn(full, args, kinds, report)
        elif full in CODE and "code" in CLEAN.union(*kinds):
            report("SRC002", f"{full}() receives tool input")
        elif full.startswith("fs.") and full[3:] in FS_READ | FS_WRITE:
            self._effect("write" if full[3:] in FS_WRITE else "read", f"{full}()", line)
            if first & {"path", "bare"}:
                note = ("; the containment check runs on a path that was not resolved, so '..' passes it"
                        if self.weak_check else "")
                report("SRC003", f"{full}() uses a path taken from tool input{note}")
        elif full in HTTP_CALLS or full.partition(".")[0] in HTTP_CLIENTS and method:
            address = constant_text(self.s, *args[0]) if args else None
            if not (address and LOOPBACK.match(address)):
                self._effect("socket" if full.startswith("net.") else "network", f"{full}()", line)
            if "url" in first and args and not self._fixed_host(args[0][0]):
                report("SRC004", f"{full}() requests a host taken from tool input")
        elif method in SQL_METHODS and args and "sql" in first:
            tokens = self.s.tokens[args[0][0]:args[0][1]]
            if (self._path(*args[0])[0] in self.sql
                    or any(SQL_TEXT.search(" ".join(t.chunks) or t.text) for t in tokens)):
                report("SRC005", f"{method}() receives a statement that contains tool input")

    def _check_spawn(self, full: str, args: list[Range], kinds: list[Kinds], report) -> None:
        s = self.s
        if not args:
            return
        if "program" in kinds[0]:
            report("SRC001", f"{full}() lets tool input choose the program")
            return
        options = object_fields(s, args[-1][0])
        uses_shell = "shell" in options and s.text(options["shell"][0]) != "false"
        if uses_shell and any("shell" in k for k in kinds):
            report("SRC001", f"{full}() uses a shell with tool input")
            return
        program = re.split(r"[\\/]", constant_text(s, *args[0]) or "")[-1].lower().removesuffix(".exe")
        if len(args) < 2 or s.text(args[1][0]) != "[":
            return
        if program in SHELLS and "shell" in kinds[1]:
            report("SRC001", f"{full}() passes tool input to {program}")
        elif program in OPTION_RISK:
            for a, b in s.split(args[1][0] + 1, s.pairs.get(args[1][0], args[1][1]), ","):
                if constant_text(s, a, b) == "--":
                    return
                path, stop = self._path(a, b)
                if stop == b and "option" in self._lookup(path):
                    report("SRC009", f"{program} receives tool input where it accepts options")
                    return

    def _fixed_host(self, i: int) -> bool:
        token = self.s.tokens[i]
        text = token.chunks[0] if token.kind == "tmpl" else token.text if token.kind == "str" else ""
        return bool(FIXED_HOST.match(text))
