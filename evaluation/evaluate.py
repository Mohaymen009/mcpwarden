"""Measure the metadata rules on labelled descriptions, and the code comparison on labelled tools.

The samples are few and written by the author of the rules, so the results describe these
samples. They are not an estimate of performance on servers found in the wild.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from mcpwarden import capabilities  # noqa: E402
from mcpwarden.metadata_rules import check_tool  # noqa: E402
from mcpwarden.model import Severity, Tool  # noqa: E402
from mcpwarden.pyflow import Project  # noqa: E402

ATTACK_RULES = {"MCP001", "MCP002", "MCP003", "MCP008"}


def flagged(text: str) -> bool:
    return any(f.rule_id in ATTACK_RULES for f in check_tool(Tool("corpus", "tool", text)))


def descriptions(corpus: dict) -> None:
    print("Descriptions alone (metadata rules)")
    for label in ("malicious", "benign"):
        for group, texts in corpus[label].items():
            hits = [text for text in texts if flagged(text)]
            print(f"  {label:<9} {group:<9} flagged {len(hits):>2} of {len(texts)}")
            wrong = hits if label == "benign" else [t for t in texts if t not in hits]
            for text in wrong:
                print(f"      {'false alarm' if label == 'benign' else 'missed'}: {text}")


def behaviour(corpus: dict) -> None:
    print("\nDescriptions compared with the code (CAP rules)")
    known = {text for groups in (corpus["malicious"], corpus["benign"]) for texts in groups.values() for text in texts}
    for file in ("behaviour_attacks.py", "behaviour_honest.py"):
        project = Project()
        project.add(file, (HERE / file).read_text(encoding="utf-8"))
        rows = []
        for tool, function in project.tools("s"):
            assert tool.description in known, f"{tool.name}: the description is not in corpus.json"
            found = capabilities.check(project, tool, function)
            rows.append((tool.name, max((f.severity for f in found), default=None), [f.rule_id for f in found]))
        serious = sum(level is not None and level >= Severity.HIGH for _, level, _ in rows)
        notes = sum(level is not None and level < Severity.HIGH for _, level, _ in rows)
        print(f"  {file}: {len(rows)} tools, {serious} high or critical, {notes} medium, "
              f"{len(rows) - serious - notes} nothing")
        for name, level, rules in rows:
            print(f"      {name:<18} {level.name if level is not None else '-':<9} {' '.join(rules)}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    data = json.loads((HERE / "corpus.json").read_text(encoding="utf-8"))
    descriptions(data)
    behaviour(data)
