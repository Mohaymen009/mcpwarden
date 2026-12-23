"""Whole-project taint analysis for Python MCP servers.

How it works, in short:

* Every parameter of a tool is untrusted. Instead of one yes/no flag, a value carries the set
  of attacks it can still cause (KINDS). shlex.quote() removes only "shell", an allow-list
  check removes everything, and a containment check removes "path".
* Each function is interpreted statement by statement with an environment that maps variables
  to those sets. Branches run on copies that are merged afterwards; a branch that ends in
  raise or return is left out, which is what makes "if bad: raise" work as a check.
* Calls to other functions of the project are followed, across files and into methods. The
  result is cached per function and per set of untrusted arguments. It also records what the
  function proved about its parameters, so "validate(x)" that raises on bad input counts.
* Values stored in attributes (self.x) are kept per class. The analysis repeats until those
  stop changing, so the order in which tools run does not matter.
"""
from __future__ import annotations

import ast
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Iterable, Iterator

from .model import Finding, Tool, shorten

Kinds = frozenset
KINDS: Kinds = frozenset({
    "shell",       # shell syntax such as ; and |
    "program",     # chooses which program runs
    "option",      # can start with '-' and be read as an option
    "code", "sql", "url", "load",
    "path",        # can leave the intended folder
    "unresolved",  # may still contain '..' or symlinks, so a containment check proves nothing
    "bare",        # not joined to a folder; a check of ROOT / x says nothing about x alone
    "unvouched",   # has not passed a function whose name says that it validates
})
CLEAN: Kinds = frozenset()

MAX_DEPTH = 15
MAX_ROUNDS = 6

SANITIZERS: dict[str, Kinds] = {
    **dict.fromkeys(("int", "float", "bool", "len", "ord", "hash", "uuid.UUID"), KINDS),
    "shlex.quote": frozenset({"shell"}),
    "os.path.basename": frozenset({"path", "unresolved", "bare"}),
    "os.path.realpath": frozenset({"unresolved"}),
    "os.path.abspath": frozenset({"unresolved"}),
    "urllib.parse.quote": frozenset({"url"}),
    "urllib.parse.quote_plus": frozenset({"url"}),
}
BOOLEAN_METHODS = {"startswith", "endswith", "isdigit", "isalnum", "isidentifier", "isdecimal",
                   "exists", "is_file", "is_dir", "is_relative_to", "is_absolute"}
JOIN_CALLS = {"os.path.join", "pathlib.Path", "pathlib.PurePath"}
MUTATORS = {"append", "extend", "insert", "add", "update", "setdefault", "appendleft"}

SHELL_CALLS = {"os.system", "os.popen", "asyncio.create_subprocess_shell",
               "subprocess.getoutput", "subprocess.getstatusoutput"}
PROCESS_CALLS = {"subprocess.run", "subprocess.call", "subprocess.check_call",
                 "subprocess.check_output", "subprocess.Popen"}
# These take the program and its arguments as separate parameters.
SPREAD_PROCESS_CALLS = {"asyncio.create_subprocess_exec", "os.execl", "os.execlp"}
CODE_CALLS = {"eval", "exec", "compile", "builtins.eval", "builtins.exec", "__import__",
              "importlib.import_module", "jinja2.Template"}
CODE_METHODS = {"from_string"}
FILE_CALLS = {"open", "io.open", "os.open", "os.remove", "os.unlink", "os.listdir", "os.scandir",
              "os.rename", "os.replace", "shutil.rmtree", "shutil.copy", "shutil.copyfile",
              "shutil.move", "aiofiles.open"}
FILE_METHODS = {"read_text", "read_bytes", "write_text", "write_bytes", "unlink", "iterdir",
                "open", "rmdir", "touch"}
HTTP_MODULES = ("requests.", "httpx.", "urllib.request.", "aiohttp.")
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "request", "urlopen", "stream"}
SQL_METHODS = {"execute", "executemany", "executescript"}
UNSAFE_LOADS = {"pickle.loads", "pickle.load", "marshal.loads", "dill.loads", "yaml.load",
                "yaml.unsafe_load", "yaml.full_load"}
SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"}
# Programs with options that write files, run commands or connect elsewhere.
OPTION_RISK = {"git", "hg", "ssh", "scp", "curl", "wget", "tar", "find", "rsync", "zip", "psql",
               "ffmpeg", "npm", "pip", "docker", "kubectl", "sed", "awk"}
# The code of ctx.validate_path(x) may be out of sight. Its name is a hint and not proof, so the
# finding stays but is marked for review.
VOUCHING = re.compile(r"(?:^|_)(?:validate|sanitize|sanitise|verify|ensure|check|assert|safe)", re.I)
UNSEEN_CHECK = "; it passed a check that the scanner cannot see into"
LOOPBACK = re.compile(r"^(?:https?|wss?)://(?:localhost|127\.\d+\.\d+\.\d+|\[::1\])(?:[:/]|$)", re.I)
FIXED_HOST = re.compile(r"^(?:https?|wss?)://[^/{}\s]+/")

FunctionNode = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass(frozen=True)
class Summary:
    """What the caller learns from a call."""
    returns: Kinds
    after: tuple[tuple[str, Kinds], ...]  # Parameter kinds that are left when it returns.


# --- program structure -----------------------------------------------------------------------
@dataclass(eq=False)
class Function:
    module: "Module"
    node: ast.FunctionDef | ast.AsyncFunctionDef
    qualname: str
    owner: "ClassInfo | None" = None
    parent: "Function | None" = None
    children: dict[str, "Function"] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.node.name

    @property
    def is_static(self) -> bool:
        return any(dotted(d) == "staticmethod" for d in self.node.decorator_list)


@dataclass(eq=False)
class ClassInfo:
    module: "Module"
    node: ast.ClassDef
    qualname: str
    methods: dict[str, Function] = field(default_factory=dict)


class Module:
    def __init__(self, name: str, label: str, text: str, is_package: bool = False):
        self.name = name
        self.label = label
        self.lines = text.splitlines()
        self.tree = ast.parse(text)
        self.package = name if is_package else name.rpartition(".")[0]
        self.functions: dict[str, Function] = {}
        self.classes: dict[str, ClassInfo] = {}
        self.all_functions: list[Function] = []
        self.aliases = self._read_imports()
        self._index(self.tree.body, None, None)

    def _read_imports(self) -> dict[str, str]:
        aliases = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for item in node.names:
                    if item.asname:
                        aliases[item.asname] = item.name
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    parts = self.package.split(".") if self.package else []
                    parts = parts[: len(parts) - (node.level - 1)]
                    base = ".".join([*parts, *([base] if base else [])])
                for item in node.names:
                    aliases[item.asname or item.name] = f"{base}.{item.name}" if base else item.name
        return aliases

    def _index(self, body: Iterable[ast.stmt], owner: ClassInfo | None, parent: Function | None) -> None:
        for node in body:
            if isinstance(node, FunctionNode):
                scope = parent.qualname if parent else owner.qualname if owner else self.name
                function = Function(self, node, f"{scope}.{node.name}".lstrip("."), owner, parent)
                self.all_functions.append(function)
                if parent:
                    parent.children[node.name] = function
                elif owner:
                    owner.methods[node.name] = function
                else:
                    self.functions[node.name] = function
                self._index(node.body, None, function)
            elif isinstance(node, ast.ClassDef):
                info = ClassInfo(self, node, f"{self.name}.{node.name}".lstrip("."))
                self.classes.setdefault(node.name, info)
                self._index(node.body, info, None)
            else:
                # Definitions inside if, try and with blocks still belong to this scope.
                for name in ("body", "orelse", "finalbody"):
                    inner = getattr(node, name, None)
                    if isinstance(inner, list):
                        self._index(inner, owner, parent)
                for handler in getattr(node, "handlers", []):
                    self._index(handler.body, owner, parent)

    def resolve(self, node: ast.AST) -> str:
        """Give the full name of an expression: with 'import subprocess as sp', sp.run -> subprocess.run."""
        name = dotted(node)
        head, _, rest = name.partition(".")
        head = self.aliases.get(head, head)
        return f"{head}.{rest}" if rest else head


def dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def parameter_names(node: ast.AST) -> list[str]:
    a = node.args
    names = [p.arg for p in a.posonlyargs + a.args + a.kwonlyargs]
    return names + [p.arg for p in (a.vararg, a.kwarg) if p]


def names_in(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def module_name(label: str) -> tuple[str, bool]:
    parts = list(PurePosixPath(label).with_suffix("").parts)
    if parts and parts[0] in ("src", "lib"):
        parts = parts[1:]
    is_package = bool(parts) and parts[-1] == "__init__"
    return ".".join(parts[:-1] if is_package else parts), is_package


class Project:
    def __init__(self) -> None:
        self.modules: list[Module] = []
        self.by_last: dict[str, list[Function | ClassInfo]] = defaultdict(list)
        self.findings: dict[tuple[str, str, int], Finding] = {}
        self.attributes: dict[tuple[str, str], Kinds] = defaultdict(frozenset)
        self.cache: dict[tuple[str, frozenset], Summary] = {}

    def add(self, label: str, text: str) -> None:
        name, is_package = module_name(label)
        module = Module(name, label, text, is_package)
        self.modules.append(module)
        for function in module.functions.values():
            self.by_last[function.name].append(function)
        for info in module.classes.values():
            self.by_last[info.node.name].append(info)

    # --- finding definitions -----------------------------------------------------------------
    def lookup(self, full_name: str) -> Function | ClassInfo | None:
        """Find a definition by full name. The scanned folder may be the package itself or its
        parent, so a unique match on the end of the name is accepted."""
        matches = [d for d in self.by_last.get(full_name.rpartition(".")[2], ())
                   if d.qualname == full_name
                   or d.qualname.endswith("." + full_name) or full_name.endswith("." + d.qualname)]
        return matches[0] if len(matches) == 1 else None

    def find_class(self, module: Module, node: ast.AST) -> ClassInfo | None:
        if isinstance(node, ast.Name) and node.id in module.classes:
            return module.classes[node.id]
        name = module.resolve(node)
        found = self.lookup(name) if "." in name else None
        return found if isinstance(found, ClassInfo) else None

    def find_method(self, info: ClassInfo, name: str, seen: frozenset = frozenset()) -> Function | None:
        if name in info.methods:
            return info.methods[name]
        for base in info.node.bases:
            parent = self.find_class(info.module, base)
            if parent and parent.qualname not in seen:
                found = self.find_method(parent, name, seen | {info.qualname})
                if found:
                    return found
        return None

    def instance_of(self, module: Module, value: ast.AST | None) -> ClassInfo | None:
        return self.find_class(module, value.func) if isinstance(value, ast.Call) else None

    def type_of(self, function: Function, node: ast.AST, local: dict[str, ClassInfo]) -> ClassInfo | None:
        """Which project class is this expression an instance of?"""
        if isinstance(node, ast.Call):
            return self.instance_of(function.module, node)
        if isinstance(node, ast.Name):
            if node.id in ("self", "cls") and function.owner:
                return function.owner
            if node.id in local:
                return local[node.id]
            for statement in function.module.tree.body:
                if isinstance(statement, ast.Assign) and any(
                        isinstance(t, ast.Name) and t.id == node.id for t in statement.targets):
                    return self.instance_of(function.module, statement.value)
        if isinstance(node, ast.Attribute):
            owner = self.type_of(function, node.value, local)
            for method in owner.methods.values() if owner else ():
                for inner in ast.walk(method.node):
                    if isinstance(inner, ast.Assign) and any(
                            isinstance(t, ast.Attribute) and t.attr == node.attr
                            and dotted(t.value) == "self" for t in inner.targets):
                        found = self.instance_of(owner.module, inner.value)
                        if found:
                            return found
        return None

    def find_callee(self, function: Function, node: ast.AST,
                    local: dict[str, ClassInfo]) -> Function | None:
        if isinstance(node, ast.Name):
            scope: Function | None = function
            while scope:
                if node.id in scope.children:
                    return scope.children[node.id]
                scope = scope.parent
            if node.id in function.module.functions:
                return function.module.functions[node.id]
        info = self.find_class(function.module, node)
        if info:
            return self.find_method(info, "__init__")
        if isinstance(node, ast.Attribute):
            owner = self.type_of(function, node.value, local)
            if owner:
                return self.find_method(owner, node.attr)
        name = function.module.resolve(node)
        found = self.lookup(name) if "." in name else None
        return found if isinstance(found, Function) else None

    # --- entry points ------------------------------------------------------------------------
    def entry_points(self) -> Iterator[tuple[Function, str, ast.Call | None]]:
        """Yield (function, kind, options) for each way of declaring a tool."""
        for module in self.modules:
            by_name = {f.name: f for f in module.all_functions}
            seen = set()
            for function in module.all_functions:
                for decorator in function.node.decorator_list:
                    call = decorator if isinstance(decorator, ast.Call) else None
                    last = dotted(call.func if call else decorator).rpartition(".")[2]
                    if last in ("tool", "call_tool") and function not in seen:
                        seen.add(function)
                        yield function, last, call
            for node in ast.walk(module.tree):
                # Server("name", on_call_tool=function), the low-level style of SDK 2.x
                for keyword in node.keywords if isinstance(node, ast.Call) else ():
                    function = by_name.get(dotted(keyword.value).rpartition(".")[2])
                    if keyword.arg == "on_call_tool" and function and function not in seen:
                        seen.add(function)
                        yield function, "call_tool", None
                # server.add_tool(function) and server.tool(...)(function)
                if not (isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Name)):
                    continue
                function = by_name.get(node.args[0].id)
                direct = isinstance(node.func, ast.Attribute) and node.func.attr == "add_tool"
                wrapped = (isinstance(node.func, ast.Call)
                           and dotted(node.func.func).rpartition(".")[2] == "tool")
                if function and function not in seen and (direct or wrapped):
                    seen.add(function)
                    yield function, "tool", node if direct else node.func

    def scan(self) -> list[Finding]:
        entries = list(self.entry_points())
        for _ in range(MAX_ROUNDS):
            before = dict(self.attributes)
            self.cache.clear()
            self.findings.clear()
            for function, _, _ in entries:
                untrusted = {name: KINDS for name in parameter_names(function.node)
                             if name not in ("self", "cls", "ctx", "context")}
                self.analyse(function, untrusted, [function.name])
            if dict(self.attributes) == before:
                break
        for module in self.modules:
            for node in ast.walk(module.tree):
                for keyword in node.keywords if isinstance(node, ast.Call) else ():
                    if (keyword.arg == "host" and isinstance(keyword.value, ast.Constant)
                            and keyword.value.value in ("0.0.0.0", "::")):
                        self.report("SRC008", module, node, f"host={keyword.value.value!r}", [])
        return sorted(self.findings.values(), key=lambda f: (f.location, f.line or 0, f.rule_id))

    def analyse(self, function: Function, untrusted: dict[str, Kinds], trace: list[str]) -> Summary:
        """Interpret a function and return what its result can still be used for."""
        untrusted = {name: kinds for name, kinds in untrusted.items() if kinds}
        key = (function.qualname, frozenset(untrusted.items()))
        if key in self.cache:
            return self.cache[key]
        self.cache[key] = Summary(CLEAN, tuple(untrusted.items()))  # Ends recursion.
        if len(trace) > MAX_DEPTH:
            return self.cache[key]
        scan = FunctionScan(self, function, untrusted, trace)
        if not scan.block(function.node.body):
            scan.exits.append(dict(scan.env))
        left = merge(scan.exits) if scan.exits else untrusted
        # A parameter that was given a new value says nothing about the caller's variable.
        after = {name: kinds if name in scan.rebound else kinds & left.get(name, CLEAN)
                 for name, kinds in untrusted.items()}
        self.cache[key] = Summary(scan.returns, tuple(after.items()))
        return self.cache[key]

    def report(self, rule: str, module: Module, node: ast.AST, detail: str, trace: list[str],
               confident: bool = True) -> None:
        line = node.lineno
        text = module.lines[line - 1] if line <= len(module.lines) else ""
        found = Finding(rule, module.label, detail if confident else detail + UNSEEN_CHECK,
                        shorten(text), line, list(trace), confident)
        # The same line can be reached with and without the check; the worse case counts.
        known = self.findings.get((rule, module.label, line))
        if known is None or confident and not known.confident:
            self.findings[rule, module.label, line] = found

    # --- tool definitions --------------------------------------------------------------------
    def tools(self, server: str) -> list[tuple[Tool, Function | None]]:
        """Read tool definitions without running the server."""
        found: list[tuple[Tool, Function | None]] = []
        for function, kind, call in self.entry_points():
            if kind == "tool":
                options = literal_keywords(call)
                found.append((Tool(
                    server=server,
                    name=str(options.get("name") or function.name),
                    description=str(options.get("description") or ast.get_docstring(function.node) or ""),
                    schema=schema_of(function.node),
                    annotations=options["annotations"] if isinstance(options.get("annotations"), dict) else {},
                    location=function.module.label,
                    line=function.node.lineno), function))
        for module in self.modules:
            for node in ast.walk(module.tree):
                # Low-level servers return types.Tool(name=..., description=..., inputSchema=...).
                if not (isinstance(node, ast.Call) and dotted(node.func).rpartition(".")[2] == "Tool"):
                    continue
                options = literal_keywords(node)
                if isinstance(options.get("name"), str):
                    schema, notes = options.get("inputSchema"), options.get("annotations")
                    found.append((Tool(
                        server, options["name"], str(options.get("description") or ""),
                        schema if isinstance(schema, dict) else {}, notes if isinstance(notes, dict) else {},
                        location=module.label, line=node.lineno), None))
        return found


def literal_keywords(call: ast.Call | None) -> dict[str, object]:
    options: dict[str, object] = {}
    for keyword in call.keywords if call else ():
        try:
            options[keyword.arg or ""] = ast.literal_eval(keyword.value)
        except (ValueError, TypeError):
            # ToolAnnotations(readOnlyHint=True) is a call, so read its keywords instead.
            if isinstance(keyword.value, ast.Call):
                options[keyword.arg or ""] = {
                    k.arg: k.value.value for k in keyword.value.keywords if isinstance(k.value, ast.Constant)}
    return options


def schema_of(node: ast.AST) -> dict[str, object]:
    """Rebuild the part of the input schema that the model reads: names and descriptions."""
    arguments = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
    properties: dict[str, dict[str, str]] = {
        a.arg: {} for a in arguments if a.arg not in ("self", "cls", "ctx")}
    defaults = dict(zip([a.arg for a in reversed(node.args.posonlyargs + node.args.args)],
                        reversed(node.args.defaults)))
    defaults.update({a.arg: d for a, d in zip(node.args.kwonlyargs, node.args.kw_defaults) if d})
    for argument in arguments:
        # Annotated[str, Field(description="...")], or a default of Field(description="...")
        for source in (argument.annotation, defaults.get(argument.arg)):
            for inner in ast.walk(source) if source is not None else ():
                if isinstance(inner, ast.Call) and argument.arg in properties:
                    text = literal_keywords(inner).get("description")
                    if isinstance(text, str):
                        properties[argument.arg]["description"] = text
    return {"type": "object", "properties": properties}


# --- interpreting one function ---------------------------------------------------------------
@dataclass
class Fact:
    """Something a condition proves about an expression."""
    kind: str  # "contained", "member", "not_option" or "proved"
    subject: ast.AST
    removed: Kinds = CLEAN  # For "proved": exactly what was ruled out.


Env = dict[str, Kinds]


def merge(environments: Iterable[Env]) -> Env:
    result: Env = {}
    for environment in environments:
        for name, kinds in environment.items():
            result[name] = result.get(name, CLEAN) | kinds
    return result


class FunctionScan:
    def __init__(self, project: Project, function: Function, untrusted: Env, trace: list[str]):
        self.project = project
        self.function = function
        self.module = function.module
        self.env: Env = dict(untrusted)
        self.trace = trace
        self.types: dict[str, ClassInfo] = {}
        self.derived: dict[str, set[str]] = {}
        self.loop_exits: list[list[Env]] = []
        self.returns: Kinds = CLEAN
        self.exits: list[Env] = []
        self.rebound: set[str] = set()
        self.weak_check = False

    # --- which attacks can this value still cause? -------------------------------------------
    def taint(self, node: ast.AST | None) -> Kinds:
        if node is None or isinstance(node, (ast.Constant, ast.Compare, ast.Lambda)):
            return CLEAN
        if isinstance(node, ast.Name):
            return self.env.get(node.id, CLEAN)
        if isinstance(node, ast.Attribute):
            if dotted(node.value) == "self" and self.function.owner:
                return self.project.attributes[self.function.owner.qualname, node.attr]
            return self.taint(node.value)
        if isinstance(node, ast.Call):
            return self._call_result(node)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return CLEAN
        if isinstance(node, ast.Subscript):
            return self.taint(node.value)  # TABLE[x] gives a value from TABLE, not x.
        if isinstance(node, ast.BinOp):
            left, right = self.taint(node.left), self.taint(node.right)
            return left | right if left else right - {"bare"}
        if isinstance(node, ast.JoinedStr) and node.values and not self.taint(node.values[0]):
            return CLEAN.union(*(self.taint(v) for v in node.values)) - {"bare"}
        if isinstance(node, ast.IfExp):
            return self.taint(node.body) | self.taint(node.orelse)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            saved = dict(self.env)
            for generator in node.generators:
                self._assign(generator.target, self.taint(generator.iter))
            values = (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
            result = CLEAN.union(*(self.taint(v) for v in values))
            self.env = saved
            return result
        return CLEAN.union(*(self.taint(child) for child in ast.iter_child_nodes(node)))

    def _call_result(self, node: ast.Call) -> Kinds:
        name = self.module.resolve(node.func)
        arguments = CLEAN.union(*(self.taint(a) for a in node.args),
                                *(self.taint(k.value) for k in node.keywords))
        if name in SANITIZERS:
            return arguments - SANITIZERS[name]
        if VOUCHING.search(name.rpartition(".")[2]):
            arguments -= {"unvouched"}
        if name in JOIN_CALLS and len(node.args) > 1 and not self.taint(node.args[0]):
            return arguments - {"bare"}
        callee = self.project.find_callee(self.function, node.func, self.types)
        if callee and callee.name != "__init__":
            return self._enter(callee, node).returns
        if not isinstance(node.func, ast.Attribute):
            return arguments
        method, receiver = node.func.attr, self.taint(node.func.value)
        if method in BOOLEAN_METHODS:
            return CLEAN
        if method == "resolve":
            return receiver - {"unresolved"}
        if method == "get" and not name.startswith(HTTP_MODULES):
            return receiver | CLEAN.union(*(self.taint(a) for a in node.args[1:]))
        return receiver | arguments

    @staticmethod
    def _parameters(callee: Function) -> list[str]:
        names = parameter_names(callee.node)
        return names[1:] if callee.owner and not callee.is_static else names

    def _bound_names(self, callee: Function, node: ast.Call) -> list[tuple[str, ast.AST]]:
        """Pair parameters with simple arguments, for facts that go back to the caller."""
        names = self._parameters(callee)
        pairs = list(zip(names, node.args)) if not any(isinstance(a, ast.Starred) for a in node.args) else []
        return pairs + [(k.arg, k.value) for k in node.keywords if k.arg in names]

    def _learn(self, callee: Function, node: ast.Call, summary: Summary) -> None:
        """validate(x) returned normally, so x has whatever property validate() enforces."""
        after = dict(summary.after)
        for parameter, argument in self._bound_names(callee, node):
            if isinstance(argument, ast.Name) and argument.id in self.env and parameter in after:
                self.env[argument.id] &= after[parameter]

    def _enter(self, callee: Function, node: ast.Call) -> Summary:
        """Analyse a project function with the taint of the arguments passed to it."""
        names = self._parameters(callee)
        passed: Env = {}
        for index, argument in enumerate(node.args):
            kinds = self.taint(argument)
            targets = names if isinstance(argument, ast.Starred) else names[index:index + 1]
            if index >= len(names) and callee.node.args.vararg:
                targets = [callee.node.args.vararg.arg]
            for name in targets:
                passed[name] = passed.get(name, CLEAN) | kinds
        for keyword in node.keywords:
            targets = names if keyword.arg is None else [keyword.arg] if keyword.arg in names else []
            for name in targets:
                passed[name] = passed.get(name, CLEAN) | self.taint(keyword.value)
        return self.project.analyse(callee, passed, self.trace + [callee.name])

    # --- statements --------------------------------------------------------------------------
    def block(self, statements: Iterable[ast.stmt]) -> bool:
        """Run statements in order. Returns True when the end cannot be reached."""
        return any(self._statement(statement) for statement in statements)

    def _statement(self, node: ast.stmt) -> bool:
        if isinstance(node, (*FunctionNode, ast.ClassDef)):
            return False  # Followed when called.
        if isinstance(node, ast.If):
            return self._if(node)
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            return self._loop(node)
        if isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
            return self._try(node)
        if isinstance(node, ast.Match):
            return self._match(node)
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                self._use(item.context_expr)
                if item.optional_vars:
                    self._assign(item.optional_vars, self.taint(item.context_expr))
            return self.block(node.body)
        if isinstance(node, (ast.Break, ast.Continue)):
            if self.loop_exits:
                self.loop_exits[-1].append(dict(self.env))
            return True

        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr) and not isinstance(getattr(child, "ctx", None), ast.Store):
                self._use(child)
        if isinstance(node, ast.Return):
            self.returns |= self.taint(node.value)
            self.exits.append(dict(self.env))
            return True
        if isinstance(node, ast.Raise):
            return True
        if isinstance(node, ast.Assert):
            self._apply(self._facts(node.test)[0])
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                self._bind(target, node.value)
        elif isinstance(node, ast.AnnAssign) and node.value:
            self._bind(node.target, node.value)
        elif isinstance(node, ast.AugAssign):
            self._assign(node.target, self.taint(node.target) | self.taint(node.value))
        return False

    def _bind(self, target: ast.AST, value: ast.AST) -> None:
        if (isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List))
                and len(target.elts) == len(value.elts)):
            pairs = [(t, v, self.taint(v)) for t, v in zip(target.elts, value.elts)]
            for inner, _, kinds in pairs:
                self._assign(inner, kinds)
            return
        self._assign(target, self.taint(value))
        if isinstance(target, ast.Name):
            sources = names_in(value)
            self.derived[target.id] = sources.union(*(self.derived.get(s, set()) for s in sources))
            info = self.project.instance_of(self.module, value)
            if info:
                self.types[target.id] = info
            else:
                self.types.pop(target.id, None)

    def _assign(self, target: ast.AST, kinds: Kinds) -> None:
        if isinstance(target, ast.Name):
            self.env[target.id] = kinds
            self.rebound.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._assign(element, kinds)
        elif isinstance(target, ast.Starred):
            self._assign(target.value, kinds)
        elif isinstance(target, ast.Attribute) and dotted(target.value) == "self" and self.function.owner:
            self.project.attributes[self.function.owner.qualname, target.attr] |= kinds
        elif isinstance(target, (ast.Attribute, ast.Subscript)) and isinstance(target.value, ast.Name):
            # Storing one untrusted item makes the container untrusted.
            self.env[target.value.id] = self.env.get(target.value.id, CLEAN) | kinds

    def _if(self, node: ast.If) -> bool:
        self._use(node.test)
        when_true, when_false = self._facts(node.test)
        before, reachable, all_paths = dict(self.env), [], []
        for facts, body in ((when_true, node.body), (when_false, node.orelse)):
            self.env = dict(before)
            self._apply(facts)
            ended = self.block(body)
            all_paths.append(self.env)
            if not ended:
                reachable.append(self.env)
        self.env = merge(reachable or all_paths)
        return not reachable

    def _loop(self, node: ast.For | ast.AsyncFor | ast.While) -> bool:
        before = dict(self.env)
        self.loop_exits.append([])
        # Two passes: a value set at the end of the body can be used at its start.
        for _ in range(2):
            if isinstance(node, ast.While):
                self._use(node.test)
            else:
                self._use(node.iter)
                self._assign(node.target, self.taint(node.iter))
            self.block(node.body)
            self.env = merge([before, self.env, *self.loop_exits[-1]])
        self.loop_exits.pop()
        self.block(node.orelse)
        return False

    def _try(self, node: ast.Try) -> bool:
        before = dict(self.env)
        ended = self.block(node.body) or self.block(node.orelse)
        after_body = self.env
        reachable = [] if ended else [after_body]
        for handler in node.handlers:
            self.env = merge([before, after_body])
            if not self.block(handler.body):
                reachable.append(self.env)
        self.env = merge(reachable or [before, after_body])
        return self.block(node.finalbody) or not reachable

    def _match(self, node: ast.Match) -> bool:
        self._use(node.subject)
        before, reachable, subject = dict(self.env), [], self.taint(node.subject)
        catch_all = False
        for case in node.cases:
            self.env = dict(before)
            for inner in ast.walk(case.pattern):
                name = getattr(inner, "name", None) or getattr(inner, "rest", None)
                if isinstance(name, str):
                    self.env[name] = subject
            catch_all |= case.guard is None and isinstance(case.pattern, ast.MatchAs) and not case.pattern.pattern
            if not self.block(case.body):
                reachable.append(self.env)
        if not catch_all:
            reachable.append(before)
        self.env = merge(reachable or [before])
        return not reachable

    # --- what a condition proves -------------------------------------------------------------
    def _facts(self, test: ast.AST) -> tuple[list[Fact], list[Fact]]:
        """Return the facts that hold when the test is true, and when it is false."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            when_true, when_false = self._facts(test.operand)
            return when_false, when_true
        if isinstance(test, ast.BoolOp):
            parts = [self._facts(value) for value in test.values]
            if isinstance(test.op, ast.And):
                return [fact for true, _ in parts for fact in true], []
            return [], [fact for _, false in parts for fact in false]
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            return self._compare_facts(test.left, test.ops[0], test.comparators[0])
        if isinstance(test, ast.Call):
            return self._call_facts(test)
        return [], []

    def _compare_facts(self, left: ast.AST, op: ast.cmpop, right: ast.AST) -> tuple[list[Fact], list[Fact]]:
        if isinstance(op, (ast.In, ast.NotIn)) and not self.taint(right):
            fact = [Fact("member", left)]
            return (fact, []) if isinstance(op, ast.In) else ([], fact)
        if isinstance(op, (ast.Eq, ast.NotEq)):
            for side, other in ((left, right), (right, left)):
                fact = None
                if isinstance(side, ast.Call) and self.module.resolve(side.func) == "os.path.commonpath":
                    fact = [Fact("contained", side)]
                elif isinstance(other, ast.Constant) and self.taint(side):
                    fact = [Fact("member", side)]
                if fact:
                    return (fact, []) if isinstance(op, ast.Eq) else ([], fact)
        if isinstance(op, (ast.Is, ast.IsNot)) and isinstance(right, ast.Constant) and right.value is None:
            when_true, when_false = self._facts(left)
            return (when_false, when_true) if isinstance(op, ast.Is) else (when_true, when_false)
        return [], []

    def _call_facts(self, test: ast.Call) -> tuple[list[Fact], list[Fact]]:
        callee = self.project.find_callee(self.function, test.func, self.types)
        if callee:
            return self._predicate_facts(callee, test)
        checked = self._pattern_check(test)
        if checked:
            return [Fact("proved", checked[0], checked[1])], []
        if isinstance(test.func, ast.Attribute):
            method, subject = test.func.attr, test.func.value
            if method == "is_relative_to":
                return [Fact("contained", subject)], []
            if method in ("isdigit", "isalnum", "isidentifier", "isdecimal"):
                return [Fact("member", subject)], []
            if (method == "startswith" and test.args and isinstance(test.args[0], ast.Constant)
                    and test.args[0].value == "-"):
                return [], [Fact("not_option", subject)]
        return [], []

    def _pattern_check(self, test: ast.Call) -> tuple[ast.AST, Kinds] | None:
        """re.fullmatch(P, x), re.match(P, x) and PATTERN.match(x), where P is a constant."""
        name = self.module.resolve(test.func)
        if name in ("re.fullmatch", "re.match") and len(test.args) >= 2:
            pattern, subject, whole = test.args[0], test.args[1], name == "re.fullmatch"
        elif (isinstance(test.func, ast.Attribute) and test.func.attr in ("fullmatch", "match")
                and isinstance(test.func.value, ast.Name) and test.args):
            pattern, subject = self._compiled_pattern(test.func.value.id), test.args[0]
            whole = test.func.attr == "fullmatch"
        else:
            return None
        if not (isinstance(pattern, ast.Constant) and isinstance(pattern.value, str)):
            return None
        removed = ruled_out_by(pattern.value, whole)
        return (subject, removed) if removed else None

    def _compiled_pattern(self, name: str) -> ast.AST | None:
        for statement in self.module.tree.body:
            if (isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Call)
                    and any(isinstance(t, ast.Name) and t.id == name for t in statement.targets)
                    and self.module.resolve(statement.value.func) == "re.compile" and statement.value.args):
                return statement.value.args[0]
        return None

    def _predicate_facts(self, callee: Function, test: ast.Call) -> tuple[list[Fact], list[Fact]]:
        """Read 'def is_allowed(x): return x in ALLOWED' as if its test were written inline."""
        body = callee.node.body[1:] if ast.get_docstring(callee.node) is not None else callee.node.body
        if not body or not isinstance(body[-1], ast.Return) or body[-1].value is None:
            return [], []
        if any(not isinstance(s, (ast.Assign, ast.AnnAssign)) for s in body[:-1]):
            return [], []
        bound = dict(self._bound_names(callee, test))
        inner = FunctionScan(self.project, callee, {n: self.taint(a) for n, a in bound.items()}, self.trace)
        inner.block(body[:-1])
        result = []
        for facts in inner._facts(body[-1].value):
            start = dict(inner.env)
            inner._apply(facts)
            result.append([Fact("proved", argument, start[name] - inner.env[name])
                           for name, argument in bound.items()
                           if name not in inner.rebound and start[name] - inner.env[name]])
            inner.env = start
        return result[0], result[1]

    def _apply(self, facts: Iterable[Fact]) -> None:
        for fact in facts:
            names = names_in(fact.subject) & self.env.keys()
            if fact.kind == "contained":
                if "unresolved" in self.taint(fact.subject):
                    self.weak_check = True
                    continue
                removed: Kinds = frozenset({"path", "unresolved", "bare"})
                # path = (ROOT / name).resolve(); checking path makes ROOT / name safe, but
                # not name by itself, so name keeps "bare".
                for source in self._sources(fact.subject):
                    self.env[source] -= {"path"}
            elif fact.kind == "not_option":
                removed = frozenset({"option"})
            elif fact.kind == "proved":
                removed = fact.removed if isinstance(fact.subject, ast.Name) else fact.removed & {"url", "path", "bare"}
            elif isinstance(fact.subject, ast.Name):
                removed = KINDS
                # host = urlparse(url).hostname; checking host also makes url safe to request.
                for source in self._sources(fact.subject):
                    self.env[source] -= {"url"}
            else:
                removed = frozenset({"url"})
            for name in names:
                self.env[name] -= removed

    def _sources(self, subject: ast.AST) -> set[str]:
        """The variables that this one was computed from."""
        found = self.derived.get(subject.id, set()) if isinstance(subject, ast.Name) else set()
        return found & self.env.keys()

    # --- dangerous calls ---------------------------------------------------------------------
    def _use(self, expression: ast.AST) -> None:
        """Check every call inside an expression."""
        inner = list(ast.walk(expression))
        saved: Env = {}
        for node in inner:
            if isinstance(node, ast.comprehension):
                for name in names_in(node.target):
                    saved.setdefault(name, self.env.get(name, CLEAN))
                self._assign(node.target, self.taint(node.iter))
        for node in inner:
            if isinstance(node, ast.NamedExpr):
                self._bind(node.target, node.value)
            elif isinstance(node, (ast.Yield, ast.YieldFrom)):
                self.returns |= self.taint(node.value)
        # "a and check(x)" may skip the check, so nothing is learned from calls like that.
        uncertain = {part for node in inner
                     if isinstance(node, (ast.BoolOp, ast.IfExp, ast.Lambda, ast.comprehension))
                     for part in ast.walk(node)}
        for node in inner:
            if isinstance(node, ast.Call):
                self._check(node, certain=node not in uncertain)
        self.env.update(saved)

    def _check(self, node: ast.Call, certain: bool) -> None:
        name = self.module.resolve(node.func)
        callee = self.project.find_callee(self.function, node.func, self.types)
        if callee:
            summary = self._enter(callee, node)
            if certain:
                self._learn(callee, node, summary)
            return
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        first = node.args[0] if node.args else None
        if certain and VOUCHING.search(name.rpartition(".")[2]):
            for argument in node.args:
                if isinstance(argument, ast.Name) and argument.id in self.env:
                    self.env[argument.id] -= {"unvouched"}
        self._check_process(node, name, first)
        if (name in CODE_CALLS or method in CODE_METHODS) and "code" in self.taint(first):
            self._report("SRC002", node, f"{name or method}() receives tool input", first)
        self._check_file(node, name, method, first)
        self._check_network(node, name)
        if method in SQL_METHODS and "sql" in self.taint(first):
            self._report("SRC005", node, f"{method}() receives a statement that contains tool input", first)
        if name in UNSAFE_LOADS and "load" in self.taint(first):
            extra = [ast.unparse(a) for a in node.args[1:]] + [ast.unparse(k.value) for k in node.keywords]
            if not any("SafeLoader" in text for text in extra):
                self._report("SRC007", node, f"{name}() parses tool input", first)
        if method in MUTATORS and isinstance(node.func.value, ast.Name):
            added = CLEAN.union(*(self.taint(a) for a in node.args))
            self.env[node.func.value.id] = self.env.get(node.func.value.id, CLEAN) | added
        if method == "relative_to" and certain:
            self._apply([Fact("contained", node.func.value)])  # Raises when it is outside.

    def _check_process(self, node: ast.Call, name: str, first: ast.AST | None) -> None:
        if name in SHELL_CALLS:
            if "shell" in self.taint(first):
                self._report("SRC001", node, f"{name}() runs tool input in a shell", first)
            return
        if name in SPREAD_PROCESS_CALLS:
            parts = list(node.args)
        elif name in PROCESS_CALLS:
            shell = any(k.arg == "shell" and not (isinstance(k.value, ast.Constant) and not k.value.value)
                        for k in node.keywords)
            if shell and "shell" in self.taint(first):
                self._report("SRC001", node, f"{name}() uses shell=True with tool input", first)
                return
            if not isinstance(first, (ast.List, ast.Tuple)):
                if "program" in self.taint(first):
                    self._report("SRC001", node, f"{name}() lets tool input choose the program", first)
                return
            parts = list(first.elts)
        else:
            return
        if not parts:
            return
        if "program" in self.taint(parts[0]):
            self._report("SRC001", node, f"{name}() lets tool input choose the program", parts[0])
            return
        program = parts[0].value if isinstance(parts[0], ast.Constant) else ""
        program = re.split(r"[\\/]", str(program))[-1].lower().removesuffix(".exe")
        texts = [str(p.value).lower() if isinstance(p, ast.Constant) else None for p in parts]
        if program in SHELLS and any("shell" in self.taint(p) for p in parts[1:]):
            self._report("SRC001", node, f"{name}() passes tool input to {program}", *parts[1:])
        elif program in OPTION_RISK:
            end = texts.index("--") if "--" in texts else len(parts)
            # f"--branch={x}" cannot become another option, so only bare values count.
            if any("option" in self.taint(p) and isinstance(p, (ast.Name, ast.Attribute, ast.Subscript))
                   for p in parts[1:end]):
                self._report("SRC009", node, f"{program} receives tool input where it accepts options", *parts[1:])

    def _check_file(self, node: ast.Call, name: str, method: str, first: ast.AST | None) -> None:
        if name in FILE_CALLS:
            subject, label = first, name
        elif method in FILE_METHODS:
            subject, label = node.func.value, method
        else:
            return
        if self.taint(subject) & {"path", "bare"}:
            note = ("; the containment check runs on a path that was not resolved, so '..' passes it"
                    if self.weak_check else "")
            self._report("SRC003", node, f"{label}() uses a path taken from tool input{note}", subject)

    def _check_network(self, node: ast.Call, name: str) -> None:
        last = name.rpartition(".")[2]
        if not name.startswith(HTTP_MODULES) or last not in HTTP_METHODS:
            return
        position = 1 if last in ("request", "stream") else 0
        url = next((k.value for k in node.keywords if k.arg == "url"), None)
        if url is None and len(node.args) > position:
            url = node.args[position]
        if url is not None and "url" in self.taint(url) and not has_fixed_host(url):
            self._report("SRC004", node, f"{name}() requests a host taken from tool input", url)

    def _report(self, rule: str, node: ast.AST, detail: str, *subjects: ast.AST | None) -> None:
        confident = any("unvouched" in self.taint(subject) for subject in subjects)
        self.project.report(rule, self.module, node, detail, self.trace, confident)


def ruled_out_by(pattern: str, whole: bool) -> Kinds:
    """Which attacks are impossible for text that matches this pattern?"""
    if not whole:
        # match() only checks the start of the text unless the pattern is anchored at the end.
        if not re.search(r"(?:\$|\\Z)$", pattern) or "|" in pattern:
            return CLEAN
    core = re.sub(r"^(?:\^|\\A)|(?:\$|\\Z)$", "", pattern)
    allows_dot = r"\." in core
    core = core.replace(r"\.", "")
    if "." in core or "[^" in core or re.search(r"\\[SWD]", core):
        return CLEAN
    kept = set()
    if allows_dot:
        kept |= {"path", "unresolved", "bare", "url"}
    if re.search(r"\\s|[ ;|&$`<>()]", re.sub(r"\(\?:|[()|]", "", core)):
        kept.add("shell")
    if re.match(r"\[(?:-|[^\]]*(?:-\]|\\-))|-", core):
        kept.add("option")
    return KINDS - kept


def has_fixed_host(url: ast.AST) -> bool:
    """f'https://api.example.com/{item}' cannot be pointed at another host."""
    while isinstance(url, ast.BinOp) and isinstance(url.op, ast.Add):
        url = url.left
    if isinstance(url, ast.JoinedStr) and url.values:
        url = url.values[0]
    return (isinstance(url, ast.Constant) and isinstance(url.value, str)
            and bool(FIXED_HOST.match(url.value)))
