"""Checks on MCP client configuration files (Claude Desktop, Claude Code, Cursor, VS Code)."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .model import SECRET_PATTERNS, Finding, mask, shorten


@dataclass
class ServerConfig:
    name: str
    command: str = ""
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)


class ConfigError(ValueError):
    pass


SECRET_NAME = re.compile(r"(?:token|secret|password|passwd|api_?key|private_?key|credential)", re.I)
# ${TOKEN}, $TOKEN, %TOKEN% and ${input:token} are references, not secrets.
REFERENCE = re.compile(r"^(?:Bearer\s+)?(?:\$\{[^}]+\}|\$\w+|%\w+%)$")
PLACEHOLDER = re.compile(r"^(?:<.*>|x+|\*+|your[-_ ].*|changeme|example|todo)?$", re.I)
DOWNLOAD_AND_RUN = re.compile(
    r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
    r"|\b(?:iex|invoke-expression)\b.*\b(?:irm|iwr|invoke-\w+request|downloadstring)\b"
    r"|\b(?:irm|iwr|downloadstring)\b.*\|\s*(?:iex|invoke-expression)\b", re.I)
BROAD_PATH = re.compile(
    r"^(?:/|~/?|\$HOME/?|%USERPROFILE%\\?|[A-Za-z]:[\\/]?|/home/[^/]+/?|/Users/[^/]+/?"
    r"|/root/?|[A-Za-z]:[\\/]Users[\\/][^\\/]+[\\/]?)$")


def load(path: Path) -> list[ServerConfig]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ConfigError(f"{path.name}: {error}") from error
    if not isinstance(data, dict):
        raise ConfigError(f"{path.name}: expected a JSON object")
    servers = data.get("mcpServers", data.get("servers"))
    if not isinstance(servers, dict):
        raise ConfigError(f"{path.name}: no 'mcpServers' or 'servers' object")
    return [_read_server(str(name), entry) for name, entry in servers.items() if isinstance(entry, dict)]


def _read_server(name: str, entry: dict[str, Any]) -> ServerConfig:
    def text_map(key: str) -> dict[str, str]:
        value = entry.get(key)
        return {str(k): str(v) for k, v in value.items()} if isinstance(value, dict) else {}

    args = entry.get("args")
    return ServerConfig(
        name=name,
        command=str(entry.get("command") or ""),
        args=[str(a) for a in args] if isinstance(args, list) else [],
        env=text_map("env"),
        url=str(entry.get("url") or ""),
        headers=text_map("headers"))


def program_name(command: str) -> str:
    """C:\\Program Files\\nodejs\\npx.cmd and npx are the same program."""
    return re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", re.split(r"[\\/]", command)[-1].lower())


def check(server: ServerConfig, label: str) -> list[Finding]:
    where = f"{label}:{server.name}"
    findings: list[Finding] = []

    def add(rule: str, detail: str, evidence: str = "") -> None:
        findings.append(Finding(rule, where, detail, shorten(evidence)))

    _check_secrets(server, add)
    package = unpinned_package(server)
    if package:
        add("CFG002", f"{package!r} runs whatever version is newest", " ".join([server.command, *server.args]))
    if DOWNLOAD_AND_RUN.search(" ".join([server.command, *server.args])):
        add("CFG003", "a remote script is piped into a shell", " ".join(server.args))
    if server.url and is_plain_remote(server.url):
        add("CFG004", "traffic and tokens can be read or changed on the network",
            urlsplit(server.url).netloc.rpartition("@")[2])
    if program_name(server.command) in ("docker", "podman"):
        _check_container(server.args, add)
    else:
        for argument in server.args:
            if BROAD_PATH.match(argument):
                add("CFG005", f"argument {argument!r} covers far more than one project")
    return findings


def _check_secrets(server: ServerConfig, add: Any) -> None:
    named = [("env", k, v) for k, v in server.env.items()]
    named += [("header", k, v) for k, v in server.headers.items()]
    named += [("argument", str(i), v) for i, v in enumerate(server.args)]
    for kind, key, value in named:
        if REFERENCE.match(value):
            continue
        known = next(((label, m.group(0)) for label, p in SECRET_PATTERNS if (m := p.search(value))), None)
        if known:
            add("CFG001", f"{kind} {key} holds a {known[0]}", mask(known[1]))
        elif kind != "argument" and (SECRET_NAME.search(key) or key.lower() == "authorization"):
            if len(value) >= 8 and not PLACEHOLDER.match(value):
                add("CFG001", f"{kind} {key} holds a literal value", mask(value))


def unpinned_package(server: ServerConfig) -> str | None:
    program = program_name(server.command)
    args = server.args
    if program == "cmd" and len(args) >= 2 and args[0].lower() == "/c":
        program, args = program_name(args[1]), args[2:]
    if program in ("npx", "bunx", "pnpx"):
        package = next((a for a in args if not a.startswith("-")), None)
        # '@scope/name@1.2.3' is pinned; '@scope/name', 'name@latest' and 'name@^1' are not.
        if package and not package.startswith((".", "/")) and not re.search(r".@v?\d+\.\d+\.\d+", package):
            return package
    elif program in ("uvx", "pipx"):
        rest = [a for a in args if a != "run"]
        if "--from" in rest and rest.index("--from") + 1 < len(rest):
            package = rest[rest.index("--from") + 1]
        else:
            package = next((a for a in rest if not a.startswith("-")), None)
        if package and not re.search(r"==\d|@\d|@[0-9a-f]{40}$", package):
            return package
    return None


def is_plain_remote(url: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "ws"):
        return False
    host = parts.hostname or ""
    if host == "localhost" or host.endswith(".localhost"):
        return False
    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        return True


def _check_container(args: list[str], add: Any) -> None:
    if "--privileged" in args:
        add("CFG006", "--privileged gives the container the host's devices and kernel features")
    for index, argument in enumerate(args):
        following = args[index + 1] if index + 1 < len(args) else ""
        if argument in ("-v", "--volume"):
            mount = following
        elif argument.startswith("--volume="):
            mount = argument.partition("=")[2]
        elif argument == "--mount" or argument.startswith("--mount="):
            text = following if argument == "--mount" else argument.partition("=")[2]
            options = dict(part.partition("=")[::2] for part in text.split(","))
            mount = options.get("source", options.get("src", "")) + ":"
        elif argument in ("--network=host", "--net=host", "--pid=host") or (
                argument in ("--network", "--net", "--pid") and following == "host"):
            add("CFG006", f"{argument} shares a host namespace")
            continue
        else:
            continue
        if "docker.sock" in mount:
            add("CFG006", "the Docker socket gives control over the host", mount)
        elif mount.startswith("/:") or re.match(r"^[A-Za-z]:[\\/]?:", mount):
            add("CFG006", "a whole host drive is mounted", mount)
