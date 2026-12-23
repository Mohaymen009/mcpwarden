"""Check the tests themselves: break mcpwarden on purpose and expect the suite to fail.

Every mutation is applied to its own temporary copy, so the real source is never changed.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
TESTS = {
    "pyflow.py": ("test_pyflow", "test_mcpwarden"),
    "jsflow.py": ("test_jsflow",),
    "capabilities.py": ("test_pyflow", "test_jsflow", "test_mcpwarden"),
    "metadata_rules.py": ("test_mcpwarden", "test_guard"),
    "pinning.py": ("test_mcpwarden", "test_guard"),
    "cli.py": ("test_mcpwarden", "test_guard"),
    "client.py": ("test_guard", "test_mcpwarden"),
    "guard.py": ("test_guard",),
    "audit.py": ("test_guard",),
}

MUTATIONS = [
    # Python analysis
    ("import aliases are not followed", "pyflow.py", "head = self.aliases.get(head, head)", "pass"),
    ("helper functions are not followed", "pyflow.py",
     "            summary = self._enter(callee, node)\n            if certain:\n"
     "                self._learn(callee, node, summary)\n", ""),
    ("results of helpers are trusted", "pyflow.py", "return self._enter(callee, node).returns", "return CLEAN"),
    ("one safe branch is enough", "pyflow.py", "merge(reachable or all_paths)", "all_paths[0]"),
    ("a branch that raises still counts", "pyflow.py",
     "            if not ended:\n                reachable.append(self.env)", "            reachable.append(self.env)"),
    ("attributes are read only once", "pyflow.py",
     "            if dict(self.attributes) == before:\n                break", "            break"),
    ("checks inside helpers prove nothing", "pyflow.py", "self.env[argument.id] &= after[parameter]", "pass"),
    ("an unresolved path passes the containment check", "pyflow.py",
     'if "unresolved" in self.taint(fact.subject):', "if False:"),
    ("a check of ROOT / x also covers x", "pyflow.py", '& {"path", "bare"}:', '& {"path"}:'),
    ("shell quoting stops every attack", "pyflow.py", '"shlex.quote": frozenset({"shell"})', '"shlex.quote": KINDS'),
    ("fixed hosts are reported", "pyflow.py", "and not has_fixed_host(url)", ""),
    ("'--' does not end the options", "pyflow.py", 'texts.index("--") if "--" in texts else len(parts)', "len(parts)"),
    ("loops run once", "pyflow.py", "for _ in range(2):", "for _ in range(1):"),
    ("an unanchored pattern is a full check", "pyflow.py", "    if not whole:\n", "    if False:\n"),
    ("the milder of two findings wins", "pyflow.py", "if known is None or confident and not known.confident:",
     "if known is None:"),
    ("a check that may be skipped counts", "pyflow.py", "certain=node not in uncertain", "certain=True"),
    # JavaScript analysis
    ("js: imports are not resolved", "jsflow.py", "self.aliases.get(head, head) + dot + rest", "path"),
    ("js: other files are not followed", "jsflow.py", 'if not full.startswith("."):', "if True:"),
    ("js: zod types are ignored", "jsflow.py", "KINDS - item.clean.get(key, CLEAN)", "KINDS"),
    ("js: callbacks get nothing from the receiver", "jsflow.py", "result | receiver)", "result)"),
    ("js: a joined path still counts as bare", "jsflow.py", 'result - {"bare"} if joined else result', "result"),
    ("js: template values are ignored", "jsflow.py", "kinds = CLEAN.union(*parts)", "kinds = CLEAN"),
    ("js: escaping tags are reported", "jsflow.py", "return CLEAN, i + 1", "return KINDS, i + 1"),
    # Code compared with description
    ("local connections count as network use", "capabilities.py",
     "if not (isinstance(address, ast.Constant) and LOOPBACK.match(str(address.value))):", "if True:"),
    ("announced effects are reported", "capabilities.py", "and not is_announced(tool, kind)", ""),
    ("effects of helpers are not seen", "capabilities.py", "pending.append(callee)", "pass"),
    ("shared helpers are reported per tool", "capabilities.py",
     "merged.setdefault((finding.rule_id, finding.evidence), [])",
     "merged.setdefault((finding.rule_id, finding.detail), [])"),
    ("two of three roles make a leak", "capabilities.py", "if not all(roles.values()):", "if not any(roles.values()):"),
    # Definitions
    ("invisible characters are kept when matching", "metadata_rules.py", "if index not in hidden", "if True"),
    ("one weak sign is enough", "metadata_rules.py", "if len(weak) >= 2", "if len(weak) >= 1"),
    ("the schema is not searched", "metadata_rules.py", 'yield from _walk(tool.schema, "inputSchema")', "yield from ()"),
    ("other fields are not searched", "metadata_rules.py", 'yield from _walk(tool.extra, "other fields")', "yield from ()"),
    ("schema changes do not affect the pin", "pinning.py", '"schema": tool.schema, ', ""),
    ("other fields do not affect the pin", "pinning.py", '"extra": tool.extra', '"extra": 0'),
    # Command line and client
    ("servers are launched without --launch", "cli.py", "if options.launch:", "if True:"),
    ("unchecked parts count as success", "cli.py", "return 2 if result.errors else 0", "return 0"),
    ("hostile definitions can be pinned", "cli.py", "if serious and not options.accept_findings:", "if False:"),
    ("servers see the whole environment", "client.py", " if k.upper() in SAFE_ENV}", "}"),
    ("redirects are followed", "client.py", "build_opener(_NoRedirect)", "build_opener()"),
    ("headers are sent without encryption", "client.py",
     "if is_plain_remote(self.server.url) and self.server.headers:", "if False:"),
    # Guard and log
    ("a tool can be called before it is listed", "guard.py", "if tool not in self.approved:", "if False:"),
    ("a changed tool stays approved", "guard.py", "self.approved.discard(tool.key)", "pass"),
    ("an answer can be given twice", "guard.py", "self.pending.pop(_key(identity), None)",
     "self.pending.get(_key(identity))"),
    ('ids 5 and "5" are the same', "guard.py", "return type(identity).__name__, identity if isinstance",
     'return "", str(identity) if isinstance'),
    ("secrets may leave in arguments", "guard.py", 'return f"an argument contains a {kind}"', 'return ""'),
    ("sampling is always allowed", "guard.py", "and not self.policy.allow_sampling", "and False"),
    ("error texts are not checked", "guard.py", 'elif isinstance(message.get("error"), dict):', "elif False:"),
    ("secrets stay in results", "guard.py", "if self.policy.redact_secrets else ()", "if False else ()"),
    ("invisible text stays in results", "guard.py", "if index not in hidden)", ")"),
    ("one weak sign marks a result", "guard.py", "if len(weak) >= 2:", "if len(weak) >= 1:"),
    ("changed instructions pass", "guard.py", "if self.policy.pins.get(text.key) != fingerprint(text):", "if False:"),
    ("the log chain is not followed", "audit.py", "if before != previous:", "if False:"),
    ("the log content is not checked", "audit.py", "if not hmac.compare_digest(", "if False and not hmac.compare_digest("),
    ("the log key is ignored", "audit.py", "if key else hashlib", "if False else hashlib"),
    ("two guards can share a log", "audit.py", "        _lock(self.handle)\n", ""),
]


def passes(project: Path, test: str) -> bool:
    return subprocess.run([sys.executable, "-B", str(project / "tests" / f"{test}.py")],
                          capture_output=True, timeout=120).returncode == 0


def survives(mutation: tuple[str, str, str, str]) -> bool:
    name, file, old, new = mutation
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        copy = Path(folder) / "p"
        shutil.copytree(PROJECT, copy, ignore=shutil.ignore_patterns(".git", "__pycache__", "evaluation"))
        target = copy / "src" / "mcpwarden" / file
        source = target.read_text(encoding="utf-8")
        if source.count(old) != 1:
            raise SystemExit(f"mutation {name!r} matches {source.count(old)} places, expected 1")
        target.write_text(source.replace(old, new), encoding="utf-8")
        compile(target.read_text(encoding="utf-8"), file, "exec")  # A syntax error would prove nothing.
        return all(passes(copy, test) for test in TESTS[file])


def main() -> int:
    with ThreadPoolExecutor(max_workers=min(12, (os.cpu_count() or 2))) as pool:
        # If the suite already fails, every mutation would look caught.
        suites = sorted({test for tests in TESTS.values() for test in tests})
        broken = [test for test, ok in zip(suites, pool.map(lambda t: passes(PROJECT, t), suites)) if not ok]
        if broken:
            print(f"cannot start: {', '.join(broken)} fails without any mutation")
            return 2
        results = list(pool.map(survives, MUTATIONS))
    for (name, *_), survived in zip(MUTATIONS, results):
        print(f"{'MISSED' if survived else 'caught'}  {name}")
    print(f"\n{results.count(False)} of {len(results)} deliberate faults caught by the tests")
    return 1 if any(results) else 0


if __name__ == "__main__":
    sys.exit(main())
