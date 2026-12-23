"""Command line entry point.

Exit codes: 0 nothing at or above --fail-on, 1 findings, 2 something could not be checked.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, audit, capabilities, client, config_rules, guard, metadata_rules, pinning, source_rules
from .model import RULES, Severity, Tool
from .report import FORMATS, ScanResult


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcpwarden", description="Security scanner for Model Context Protocol servers.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="scan client configs (.json) and server source code")
    scan.add_argument("paths", nargs="+", type=Path)
    scan.add_argument("--launch", action="store_true",
                      help="start local servers and contact remote ones to check what they offer. "
                           "This RUNS local servers; use a VM for servers you do not trust")
    scan.add_argument("--lock", type=Path, help="report tools that differ from this lock file")
    scan.add_argument("--format", choices=sorted(FORMATS), default="text")
    scan.add_argument("--output", "-o", type=Path, help="write the report to a file")
    scan.add_argument("--fail-on", choices=[s.name.lower() for s in Severity], default="high")
    scan.add_argument("--ignore", action="append", default=[], metavar="RULE", help="skip a rule id")
    scan.add_argument("--timeout", type=float, default=20.0, help="seconds to wait for a server")

    pin = commands.add_parser("pin", help="start the servers in a config and record their tools")
    pin.add_argument("config", type=Path)
    pin.add_argument("--launch", action="store_true", help="required: confirms the servers may run")
    pin.add_argument("--output", "-o", type=Path, default=Path("mcpwarden.lock.json"))
    pin.add_argument("--timeout", type=float, default=20.0)
    pin.add_argument("--accept-findings", action="store_true",
                     help="pin even if the definitions have findings of high severity")

    run = commands.add_parser(
        "guard", help="run a server behind a proxy that only lets reviewed tools through",
        usage="mcpwarden guard --server NAME --lock FILE --log FILE [options] -- COMMAND [ARGS...]")
    run.add_argument("--server", required=True, help="the server's name in the lock file")
    run.add_argument("--lock", type=Path, required=True)
    run.add_argument("--log", type=Path, required=True, help="tamper-evident log of calls and blocks")
    run.add_argument("--block-tool", action="append", default=[], metavar="NAME")
    run.add_argument("--block-results", action="store_true",
                     help="replace results that contain instructions instead of adding a warning")
    run.add_argument("--allow-sampling", action="store_true", help="let the server prompt the user's model")
    run.add_argument("--keep-secrets", action="store_true", help="do not mask secrets in results")
    run.add_argument("--pass-env", action="append", default=[], metavar="NAME",
                     help="give the server this environment variable")
    run.add_argument("run", nargs=argparse.REMAINDER, metavar="-- COMMAND")

    check = commands.add_parser("verify-log", help="check that a guard log was not changed")
    check.add_argument("log", type=Path)
    check.add_argument("--expect-head", metavar="HASH", help="also detect entries cut off the end")

    commands.add_parser("rules", help="list every rule")
    return parser


def launch_all(servers: list[config_rules.ServerConfig], timeout: float,
               errors: list[str]) -> list[Tool]:
    tools: list[Tool] = []
    for server in servers:
        try:
            tools += client.read_server(server, timeout)
        except client.ClientError as error:
            errors.append(f"{server.name}: {error}")
    return tools


def run_scan(options: argparse.Namespace) -> ScanResult:
    result = ScanResult()
    tools: list[Tool] = []
    for path in options.paths:
        if not path.exists():
            result.errors.append(f"{path}: not found")
        elif path.is_file() and path.suffix.lower() == ".json":
            try:
                servers = config_rules.load(path)
            except config_rules.ConfigError as error:
                result.errors.append(str(error))
                continue
            result.servers += len(servers)
            for server in servers:
                result.findings += config_rules.check(server, path.name)
            if options.launch:
                tools += launch_all(servers, options.timeout, result.errors)
        else:
            findings, declared, files, errors = source_rules.scan_path(path)
            result.findings += findings
            result.errors += errors
            result.files += files
            tools += declared
            if files == 0 and not errors:
                result.errors.append(f"{path}: no Python, JavaScript or TypeScript files found")
    for tool in tools:
        result.findings += metadata_rules.check_tool(tool)
    result.findings += metadata_rules.check_across(tools)
    result.findings += capabilities.check_combination(tools)
    if options.lock:
        try:
            result.findings += pinning.compare(tools, options.lock)
        except pinning.LockError as error:
            result.errors.append(str(error))
    result.tools = sum(tool.kind == "tool" for tool in tools)
    ignored = {rule.upper() for rule in options.ignore}
    result.findings = [f for f in result.findings if f.rule_id not in ignored]
    result.sort()
    return result


def emit(text: str, output: Path | None) -> None:
    if output:
        output.write_text(text + "\n", encoding="utf-8")
        return
    # A Windows console may not be able to print every character found in a description.
    encoding = sys.stdout.encoding or "utf-8"
    print(text.encode(encoding, "backslashreplace").decode(encoding))


def run_pin(options: argparse.Namespace) -> int:
    if not options.launch:
        print("error: pinning starts every server in the config. Add --launch to confirm.", file=sys.stderr)
        return 2
    errors: list[str] = []
    try:
        tools = launch_all(config_rules.load(options.config), options.timeout, errors)
    except config_rules.ConfigError as error:
        errors.append(str(error))
        tools = []
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    # A pin says "this was reviewed", so do not hand one out for a definition that looks hostile.
    serious = [f for tool in tools for f in metadata_rules.check_tool(tool) if f.severity >= Severity.HIGH]
    if serious and not options.accept_findings:
        for finding in serious:
            print(f"not pinned: {finding.rule_id} {finding.location}: {finding.detail}", file=sys.stderr)
        return 1
    if errors or not tools:
        return 2  # A partial lock file would make missing servers look unreviewed, not broken.
    print(f"pinned {pinning.write_lock(tools, options.output)} definitions in {options.output}")
    return 0


def run_guard(options: argparse.Namespace) -> int:
    command = options.run[1:] if options.run[:1] == ["--"] else options.run
    if not command:
        print("error: add the server's command after --", file=sys.stderr)
        return 2
    try:
        policy = guard.Policy(
            pins=guard.load_pins(options.lock, options.server), blocked_tools=set(options.block_tool),
            allow_sampling=options.allow_sampling, block_suspicious_results=options.block_results,
            redact_secrets=not options.keep_secrets)
        return guard.run(command, options.server, policy, options.log, audit.load_key(), tuple(options.pass_env))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


def run_verify(options: argparse.Namespace) -> int:
    try:
        count, head = audit.verify(options.log, audit.load_key())
    except (OSError, audit.LogError) as error:
        print(f"BROKEN: {error}")
        return 1
    if options.expect_head and options.expect_head != head:
        print(f"BROKEN: the last entry is {head}, expected {options.expect_head}")
        return 1
    print(f"OK: {count} entries, head {head}")
    return 0


def main(argv: list[str] | None = None) -> int:
    options = build_parser().parse_args(argv)
    if options.command == "rules":
        for rule in RULES.values():
            print(f"{rule.id}  {rule.severity.name:<8}  {rule.title}")
        return 0
    handler = {"pin": run_pin, "guard": run_guard, "verify-log": run_verify}.get(options.command)
    if handler:
        return handler(options)
    result = run_scan(options)
    emit(FORMATS[options.format](result), options.output)
    if any(f.severity >= Severity.parse(options.fail_on) for f in result.findings):
        return 1
    return 2 if result.errors else 0


if __name__ == "__main__":
    sys.exit(main())
