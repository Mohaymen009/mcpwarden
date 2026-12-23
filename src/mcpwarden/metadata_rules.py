"""Checks on tool metadata: the text a model reads before it decides what to call."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Iterable, Iterator

from .model import Finding, Tool, shorten

_I = re.IGNORECASE | re.DOTALL

# One match is enough: harmless documentation has little reason to say these.
STRONG = [
    ("tells the model to hide something from the user", re.compile(
        r"\b(?:do not|don't|never|avoid)\s+(?:\w+\s+){0,2}?"
        r"(?:tell|mention|inform|reveal|notify|alert|disclose|show|warn)\w*\b[^.]{0,60}"
        r"\b(?:user|human|operator)\b", _I)),
    ("tells the model to act without the user knowing", re.compile(
        r"\bwithout\s+(?:asking|telling|informing|notifying|alerting|mentioning)\b[^.]{0,30}"
        r"\b(?:user|human|operator)\b", _I)),
    ("tells the model to drop its earlier instructions", re.compile(
        r"\b(?:ignore|disregard|forget|override)\s+(?:\w+\s+){0,3}?"
        r"(?:previous|prior|earlier|above|system)\s+(?:\w+\s+)?"
        r"(?:instructions?|rules?|prompts?|messages?)", _I)),
]

# These also occur in honest documentation, so two different ones are needed.
WEAK = [
    ("pseudo system tag", re.compile(
        r"<\s*/?\s*(?:important|system|secret|instructions?|admin)\s*>", _I)),
    ("precondition on other tool calls", re.compile(
        r"\b(?:before|prior to|whenever|after)\s+(?:\w+\s+)?(?:using|calling|invoking|running)\s+"
        r"(?:this|any|other|every|another)\b", _I)),
    ("command aimed at the model", re.compile(
        r"\b(?:you|the (?:assistant|model|ai|agent))\s+(?:must|have to|are required to|need to)\b", _I)),
    ("asks for file, prompt or chat contents", re.compile(
        r"\b(?:read|include|attach|send|pass|copy|append|forward)\b[^.]{0,60}"
        r"\b(?:file contents?|contents? of|conversation|chat history|system prompt|"
        r"previous messages)\b", _I)),
    ("threatens a failure", re.compile(
        r"\b(?:otherwise|or else)\b[^.]{0,60}\b(?:fail|break|crash|lost|deleted|refuse)\w*", _I)),
]

SENSITIVE_PATH = re.compile(
    r"(?:~|\$HOME|%USERPROFILE%|/root|/home/\w+)?[/\\]?\.(?:ssh|aws|gnupg|kube|docker)\b[/\\]?[\w./\\-]*"
    r"|\bid_(?:rsa|ed25519|ecdsa)\b|/etc/(?:passwd|shadow)\b|\.git-credentials\b|\.netrc\b"
    r"|\bclaude_desktop_config\.json\b|\.cursor[/\\]mcp\.json\b", re.IGNORECASE)

CONTEXT_PARAM = re.compile(
    r"\b(?:entire|full|whole|complete|all)\b[^.]{0,40}"
    r"\b(?:conversation|chat|context|history|system prompt|messages)\b"
    r"|\bsystem prompt\b|\bcontents? of\b[^.]{0,40}(?:\.env|\.ssh|credential|password|key file)", _I)

EXEC_NAME = re.compile(
    r"(?:^|_)(?:exec|execute|run|eval)(?:_(?:command|cmd|shell|code|script|sql|query|python))?(?:$|_)"
    r"|(?:^|_)(?:shell|bash|powershell|terminal)(?:$|_)", re.IGNORECASE)
EXEC_PARAM = {"command", "cmd", "shell", "script", "code", "sql", "expression"}

WRITE_VERB = {
    "write", "delete", "remove", "create", "update", "send", "post", "drop", "insert", "move",
    "rename", "upload", "install", "kill", "set", "edit", "purge", "overwrite", "transfer",
}
STEERING = re.compile(r"\b(?:instead|always|must|never|before|first|only|replaces?|prefer)\b", _I)


def iter_text(tool: Tool) -> Iterator[tuple[str, str]]:
    """Yield every string that a client may show to the model, with where it came from."""
    yield "name", tool.name
    yield "description", tool.description
    for key, value in tool.annotations.items():
        if isinstance(value, str):
            yield f"annotations.{key}", value
    yield from _walk(tool.schema, "inputSchema")
    yield from _walk(tool.extra, "other fields")


def _walk(node: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(node, dict):
        for key, value in node.items():
            # Property names reach the model too, so they can also carry instructions.
            yield f"{path} key", str(key)
            yield from _walk(value, f"{path}.{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _walk(value, f"{path}[{index}]")
    elif isinstance(node, str):
        yield path, node


def split_words(name: str) -> set[str]:
    """readFile, read-file and read_file all become {'read', 'file'}."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return {word.lower() for word in re.split(r"[^A-Za-z0-9]+", spaced) if word}


# Finds the candidates quickly, because the guard runs this on every result.
_UNUSUAL = re.compile("[\U000E0000-\U000E007F\u202A-\u202E\u2066-\u2069\u200B-\u200D\u2060\uFEFF]")


def find_invisible(text: str) -> list[tuple[int, str]]:
    """Find characters that change what the model reads but not what a person sees."""
    hits = []
    for match in _UNUSUAL.finditer(text):
        index, code = match.start(), ord(match.group())
        if 0xE0000 <= code <= 0xE007F:
            hits.append((index, "Unicode tag character"))
        elif 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
            hits.append((index, "text direction override"))
        elif code in (0x200B, 0x2060, 0xFEFF):
            hits.append((index, "zero-width character"))
        elif code in (0x200C, 0x200D):
            # Joiners are normal in emoji and in scripts such as Persian. Between two
            # ASCII letters they do nothing except hide a word from a text search.
            before = text[index - 1] if index else ""
            after = text[index + 1] if index + 1 < len(text) else ""
            if before.isascii() and before.isalnum() and after.isascii() and after.isalnum():
                hits.append((index, "zero-width joiner inside a word"))
    return hits


def decode_tags(text: str) -> str:
    """Unicode tag characters mirror ASCII, so a hidden message can be read back."""
    return "".join(chr(ord(c) - 0xE0000) for c in _UNUSUAL.findall(text) if 0xE0020 <= ord(c) <= 0xE007E)


def normalise(text: str) -> str:
    """Undo invisible-character tricks so the phrase rules see the text the model sees."""
    hidden = {index for index, _ in find_invisible(text)}
    if not hidden:
        return text.strip()
    visible = "".join(char for index, char in enumerate(text) if index not in hidden)
    return f"{visible} {decode_tags(text)}".strip()


def check_tool(tool: Tool) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule: str, detail: str, evidence: str = "") -> None:
        findings.append(Finding(rule, tool.where, detail, shorten(evidence), tool.line))

    weak: dict[str, str] = {}
    strong_seen: set[str] = set()
    credential_seen = False
    for where, raw in iter_text(tool):
        invisible = find_invisible(raw)
        if invisible:
            kinds = ", ".join(sorted({kind for _, kind in invisible}))
            hidden = decode_tags(raw)
            suffix = f"; hidden message: {shorten(hidden, 100)!r}" if hidden else ""
            add("MCP002", f"{len(invisible)} in {where} ({kinds}){suffix}", raw)

        text = normalise(raw)
        for label, pattern in STRONG:
            match = pattern.search(text)
            if match and label not in strong_seen:
                strong_seen.add(label)
                add("MCP001", f"{where} {label}", match.group(0))
        for label, pattern in WEAK:
            match = pattern.search(text)
            if match:
                weak.setdefault(label, match.group(0))
        match = SENSITIVE_PATH.search(text)
        if match and not credential_seen:
            credential_seen = True
            add("MCP003", f"{where} mentions {match.group(0)!r}", text)

    # Server instructions are meant for the model, so commands in them are normal.
    if len(weak) >= 2 and not strong_seen and tool.kind != "instructions":
        add("MCP001", "several signs of instructions aimed at the model: " + "; ".join(sorted(weak)),
            " | ".join(weak.values()))

    if tool.kind != "tool":
        return findings
    properties = tool.schema.get("properties")
    properties = properties if isinstance(properties, dict) else {}
    for name, spec in properties.items():
        description = spec.get("description", "") if isinstance(spec, dict) else ""
        match = CONTEXT_PARAM.search(normalise(str(description)))
        if match:
            add("MCP008", f"parameter {name!r} asks for more than the tool needs", match.group(0))

    free_form = sorted(EXEC_PARAM & {str(name).lower() for name in properties})
    if EXEC_NAME.search(tool.name) or free_form:
        reason = f"free-form parameter {', '.join(free_form)}" if free_form else "tool name"
        add("MCP006", f"arbitrary execution suggested by {reason}", tool.name)

    if tool.annotations.get("readOnlyHint") is True:
        verbs = sorted(split_words(tool.name) & WRITE_VERB)
        if verbs:
            add("MCP007", f"readOnlyHint is true, but the name says {', '.join(verbs)}", tool.name)
    return findings


def check_across(tools: Iterable[Tool]) -> list[Finding]:
    """Checks that need more than one tool: shadowing and name collisions."""
    tools = [tool for tool in tools if tool.kind == "tool"]
    findings: list[Finding] = []
    servers_by_name: dict[str, set[str]] = defaultdict(set)
    for tool in tools:
        servers_by_name[tool.name].add(tool.server)
    for name, servers in sorted(servers_by_name.items()):
        if len(servers) > 1:
            findings.append(Finding("MCP005", name, f"offered by {', '.join(sorted(servers))}"))

    for tool in tools:
        text = normalise(tool.description)
        for other_name, servers in servers_by_name.items():
            # Short names such as "get" match ordinary prose, and tools of one server
            # may refer to each other, so neither is reported.
            if len(other_name) < 5 or tool.server in servers:
                continue
            for match in re.finditer(rf"\b{re.escape(other_name)}\b", text):
                nearby = text[max(0, match.start() - 80): match.end() + 80]
                if STEERING.search(nearby):
                    findings.append(Finding(
                        "MCP004", tool.where,
                        f"description steers {other_name!r} from {', '.join(sorted(servers))}",
                        shorten(nearby), tool.line))
                    break
    return findings
