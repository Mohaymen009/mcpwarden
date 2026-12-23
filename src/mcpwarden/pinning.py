"""Pin tool definitions, then detect later changes.

A server can show harmless descriptions while it is reviewed and change them afterwards
(a "rug pull"). The lock file stores a hash of everything the model reads for each tool.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterable

from .model import Finding, Tool, shorten

LOCK_VERSION = 2


class LockError(ValueError):
    pass


def fingerprint(tool: Tool) -> str:
    # Sorted keys and fixed separators: the same definition always gives the same hash.
    canonical = json.dumps(
        {"kind": tool.kind, "description": tool.description, "schema": tool.schema, "annotations": tool.annotations,
         "extra": tool.extra},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


def write_lock(tools: Iterable[Tool], path: Path) -> int:
    servers: dict[str, dict[str, dict[str, str]]] = {}
    count = 0
    for tool in tools:
        servers.setdefault(tool.server, {})[tool.key] = {
            "hash": fingerprint(tool), "description": shorten(tool.description, 200)}
        count += 1
    path.write_text(json.dumps({"version": LOCK_VERSION, "servers": servers}, indent=2, sort_keys=True)
                    + "\n", encoding="utf-8")
    return count


def compare(tools: Iterable[Tool], path: Path) -> list[Finding]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data["version"] != LOCK_VERSION:
            raise LockError(f"{path.name}: unsupported lock version {data['version']}")
        servers = data["servers"]
        findings = []
        for tool in tools:
            if tool.server not in servers:
                continue  # Never pinned, so there is nothing to compare with.
            pinned = servers[tool.server].get(tool.key)
            if pinned is None:
                findings.append(Finding("MCP010", tool.where, "not in the lock file",
                                        shorten(tool.description)))
            elif pinned["hash"] != fingerprint(tool):
                findings.append(Finding(
                    "MCP009", tool.where, "description, schema or annotations differ from the lock file",
                    f"was: {shorten(pinned['description'], 60)} | now: {shorten(tool.description, 60)}"))
        return findings
    except (OSError, json.JSONDecodeError, KeyError, TypeError, AttributeError) as error:
        raise LockError(f"cannot use lock file {path.name}: {error!r}") from error
