"""Output formats: text for people, JSON for scripts, SARIF for GitHub code scanning."""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field

from . import __version__
from .model import RULES, Finding, Severity


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    files: int = 0
    servers: int = 0
    tools: int = 0

    def sort(self) -> None:
        self.findings.sort(key=lambda f: (-f.severity, f.location, f.line or 0, f.rule_id))


def as_text(result: ScanResult) -> str:
    lines = [f"mcpwarden {__version__}: {result.servers} server entries, {result.tools} tools, "
             f"{result.files} source files", ""]
    for finding in result.findings:
        place = f"{finding.location}:{finding.line}" if finding.line else finding.location
        lines.append(f"[{finding.severity.name}] {finding.rule_id} {finding.rule.title}"
                     + ("" if finding.confident else " (needs review)"))
        lines.append(f"  where: {place}")
        lines.append(f"  what:  {finding.detail}")
        if finding.evidence:
            lines.append(f"  text:  {finding.evidence}")
        if len(finding.trace) > 1:
            lines.append(f"  path:  {' -> '.join(finding.trace)}")
        lines += [f"  fix:   {finding.rule.fix}", ""]
    lines += [f"[ERROR] {error}" for error in result.errors]
    counts = Counter(f.severity for f in result.findings)
    summary = ", ".join(f"{counts[s]} {s.name.lower()}" for s in sorted(Severity, reverse=True) if counts[s])
    lines.append(f"Result: {summary or 'no findings'}"
                 + (f"; {len(result.errors)} part(s) could not be checked" if result.errors else ""))
    return "\n".join(lines)


def as_json(result: ScanResult) -> str:
    return json.dumps({
        "tool": "mcpwarden", "version": __version__,
        "scanned": {"servers": result.servers, "tools": result.tools, "files": result.files},
        "findings": [f.to_dict() for f in result.findings], "errors": result.errors}, indent=2)


def as_sarif(result: ScanResult) -> str:
    level = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
             Severity.LOW: "note", Severity.INFO: "note"}
    # GitHub reads this number to rank security alerts.
    score = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.0",
             Severity.LOW: "3.0", Severity.INFO: "0.0"}
    order = list(RULES)
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "mcpwarden", "version": __version__,
                "rules": [{
                    "id": r.id, "name": r.title.title().replace(" ", ""),
                    "shortDescription": {"text": r.title}, "help": {"text": r.fix},
                    "defaultConfiguration": {"level": level[r.severity]},
                    "properties": {"security-severity": score[r.severity], "tags": ["security"]},
                } for r in RULES.values()]}},
            "invocations": [{
                "executionSuccessful": not result.errors,
                "toolExecutionNotifications": [
                    {"level": "error", "message": {"text": e}} for e in result.errors]}],
            "results": [{
                "ruleId": f.rule_id, "ruleIndex": order.index(f.rule_id), "level": level[f.severity],
                "message": {"text": f"{f.rule.title}: {f.detail}. {f.rule.fix}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.location.replace("\\", "/").replace(" ", "%20")},
                    "region": {"startLine": f.line or 1}}}],
            } for f in result.findings]}]}, indent=2)


FORMATS = {"text": as_text, "json": as_json, "sarif": as_sarif}
