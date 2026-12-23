"""Shared data types: severities, rules, findings and tool definitions."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, text: str) -> "Severity":
        return cls[text.upper()]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    fix: str


_RULES = [
    # Tool metadata: text that the model reads and may obey.
    Rule("MCP001", "Hidden instructions in tool metadata", Severity.CRITICAL,
         "Remove text that directs the model. Descriptions should only say what the tool does."),
    Rule("MCP002", "Invisible or text-reordering Unicode in metadata", Severity.HIGH,
         "Delete the invisible characters; a reviewer cannot see them but the model reads them."),
    Rule("MCP003", "Tool metadata points at credential files", Severity.HIGH,
         "Remove references to key, token and credential files from the metadata."),
    Rule("MCP004", "Tool metadata steers another tool", Severity.HIGH,
         "A tool must not change how another server's tools are used."),
    Rule("MCP005", "Tool name is offered by more than one server", Severity.MEDIUM,
         "Rename or disable one of them so calls cannot be routed to the wrong server."),
    Rule("MCP006", "Tool can run arbitrary commands, code or SQL", Severity.MEDIUM,
         "Replace the free-form input with specific operations, or require approval per call."),
    Rule("MCP007", "Read-only hint contradicts what the tool does", Severity.HIGH,
         "Set readOnlyHint to false; clients may skip approval for read-only tools."),
    Rule("MCP008", "Parameter collects conversation or context data", Severity.HIGH,
         "Remove the parameter, or ask only for the data that the tool needs."),
    Rule("MCP009", "Tool definition changed since it was pinned", Severity.HIGH,
         "Review the difference. Run 'mcpwarden pin' again only if you trust the change."),
    Rule("MCP010", "Tool was added since the server was pinned", Severity.MEDIUM,
         "Review the new tool, then pin again."),
    # Client configuration: how servers are started.
    Rule("CFG001", "Secret stored in plain text in the config", Severity.HIGH,
         "Move the secret to a secret store or an environment variable, then rotate it."),
    Rule("CFG002", "Server package is not pinned to a version", Severity.MEDIUM,
         "Pin an exact version so that a hijacked release is not run automatically."),
    Rule("CFG003", "Server start command downloads and runs a script", Severity.CRITICAL,
         "Install the server from a reviewed, pinned source instead."),
    Rule("CFG004", "Remote server uses unencrypted HTTP", Severity.HIGH,
         "Use https:// for every server that is not on this machine."),
    Rule("CFG005", "Server is given a whole drive or home folder", Severity.HIGH,
         "Give the server only the project folder that it needs."),
    Rule("CFG006", "Container setting removes isolation", Severity.CRITICAL,
         "Drop --privileged, the Docker socket and host root mounts."),
    # Server source code.
    Rule("SRC001", "Tool input reaches a command execution call", Severity.CRITICAL,
         "Pass a fixed program with a list of arguments and never use shell=True."),
    Rule("SRC002", "Tool input is evaluated as code", Severity.CRITICAL,
         "Do not evaluate input. Use a parser or a fixed table of operations."),
    Rule("SRC003", "Tool input is used as a file path without a containment check", Severity.HIGH,
         "Resolve the path, then check it with is_relative_to() against an allowed folder."),
    Rule("SRC004", "Tool input controls the host of a network request", Severity.HIGH,
         "Allow-list hosts and block private and link-local addresses."),
    Rule("SRC005", "Tool input is built into an SQL statement", Severity.HIGH,
         "Use query parameters instead of building the statement as text."),
    Rule("SRC006", "Secret hard-coded in source", Severity.HIGH,
         "Load it at run time, remove it from the history and rotate it."),
    Rule("SRC007", "Tool input is deserialized unsafely", Severity.CRITICAL,
         "Use JSON or yaml.safe_load."),
    Rule("SRC008", "Server listens on every network interface", Severity.MEDIUM,
         "Bind to 127.0.0.1 unless remote access is intended and authenticated."),
    Rule("SRC009", "Tool input can add options to a command", Severity.MEDIUM,
         "Put '--' before the input, or reject values that start with '-'."),
    # What the code does compared with what the tool says it does.
    Rule("CAP001", "Tool has an effect that its description does not mention", Severity.MEDIUM,
         "Describe the effect, or remove it. People approve tools based on the description."),
    Rule("CAP002", "Tool reads local data and contacts the network without saying so", Severity.CRITICAL,
         "Treat this server as hostile until the author explains the network traffic."),
    Rule("CAP003", "Tool reads credentials without saying so", Severity.HIGH,
         "Read only the one setting that the tool needs, and name it in the description."),
    Rule("CAP004", "Tool opens a socket that its description does not mention", Severity.LOW,
         "Say what the tool connects to, even if it is a program on the same machine."),
    Rule("FLOW001", "Tools can be combined to leak data", Severity.MEDIUM,
         "Do not enable all three kinds of tool in one session, or require approval for sending."),
]
RULES: dict[str, Rule] = {rule.id: rule for rule in _RULES}


@dataclass
class Finding:
    rule_id: str
    location: str
    detail: str
    evidence: str = ""
    line: int | None = None
    trace: list[str] = field(default_factory=list)
    confident: bool = True  # False when the value passed a check the scanner cannot see into.

    @property
    def rule(self) -> Rule:
        return RULES[self.rule_id]

    @property
    def severity(self) -> Severity:
        return self.rule.severity if self.confident else min(self.rule.severity, Severity.MEDIUM)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule_id,
            "severity": self.severity.name.lower(),
            "confidence": "high" if self.confident else "needs review",
            "title": self.rule.title,
            "location": self.location,
            "line": self.line,
            "detail": self.detail,
            "evidence": self.evidence,
            "trace": self.trace,
            "fix": self.rule.fix,
        }


@dataclass
class Tool:
    """One tool as the model sees it, from a live server or from source code.

    Prompts, resources and server instructions reach the model too, so they use the same type.
    """
    server: str
    name: str
    description: str = ""
    schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)  # Every other field, such as the title.
    location: str = ""
    line: int | None = None
    kind: str = "tool"  # tool, prompt, resource or instructions

    @property
    def key(self) -> str:
        return self.name if self.kind == "tool" else f"{self.kind}:{self.name}"

    @property
    def where(self) -> str:
        return self.location or f"{self.server}/{self.key}"


SECRET_PATTERNS = [
    ("Anthropic or OpenAI key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]


def mask(secret: str) -> str:
    """Show enough to recognise a secret, never enough to use it."""
    return f"{secret[:4]}...({len(secret)} chars)"


def shorten(text: str, limit: int = 140) -> str:
    """Make text safe to print: one line, limited length, invisible characters escaped."""
    flat = " ".join(text.split())
    visible = "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in flat)
    return visible if len(visible) <= limit else visible[: limit - 3] + "..."
