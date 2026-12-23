"""Measure how long one tool call takes with and without the guard in between."""
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(SRC))

from mcpwarden import client, pinning  # noqa: E402

TOOL = {"name": "echo", "description": "Returns text.", "inputSchema": {"type": "object"}}
SERVER = f"""
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m["method"] == "tools/list":
        r = {{"tools": [{TOOL!r}]}}
    else:
        r = {{"content": [{{"type": "text", "text": "word " * m["params"]["arguments"]["words"]}}]}}
    print(json.dumps({{"jsonrpc": "2.0", "id": m["id"], "result": r}}), flush=True)
"""
CALLS = 400


def measure(command: list[str], words: int) -> float:
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               env={**os.environ, "PYTHONPATH": str(SRC)})

    def ask(identity: int, method: str, params: dict) -> None:
        process.stdin.write(json.dumps({"jsonrpc": "2.0", "id": identity, "method": method,
                                        "params": params}).encode() + b"\n")
        process.stdin.flush()
        assert "result" in json.loads(process.stdout.readline())

    ask(0, "tools/list", {})
    times = []
    for number in range(1, CALLS + 1):
        start = time.perf_counter()
        ask(number, "tools/call", {"name": "echo", "arguments": {"words": words}})
        times.append(time.perf_counter() - start)
    process.stdin.close()
    process.wait(timeout=10)
    process.stdout.close()
    return statistics.median(times) * 1000


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        lock, server = Path(folder, "lock.json"), [sys.executable, "-c", SERVER]
        pinning.write_lock([client.tool_from("s", TOOL)], lock)
        for words in (10, 10_000):
            direct = measure(server, words)
            guarded = measure([sys.executable, "-m", "mcpwarden", "guard", "--server", "s", "--lock", str(lock),
                               "--log", str(Path(folder, f"{words}.jsonl")), "--", *server], words)
            print(f"result of {words * 5:>6} characters: direct {direct:.2f} ms, guarded {guarded:.2f} ms (median)")


if __name__ == "__main__":
    main()
