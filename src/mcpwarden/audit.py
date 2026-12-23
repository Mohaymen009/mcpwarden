"""An append-only log in which every entry contains the hash of the one before it.

Changing, removing or reordering entries breaks the chain. Two things a plain chain cannot
show are covered separately:

* Someone who can write the file could rebuild the whole chain. With a key (MCPWARDEN_LOG_KEY)
  the hashes become HMACs, which cannot be rebuilt without that key.
* Cutting entries off the end leaves a valid, shorter chain. Keep the head that 'verify-log'
  prints somewhere else and pass it back with --expect-head.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

START = "0" * 64
KEY_VARIABLE = "MCPWARDEN_LOG_KEY"


class LogError(ValueError):
    pass


def _lock(handle: Any) -> None:
    """Two writers would each continue the chain from their own copy of the head and break it."""
    try:
        if os.name == "nt":
            import msvcrt
            # Windows locks byte ranges, and a locked range cannot be read. This one is far past
            # the end of the file, so verify-log still works while the guard is running.
            os.lseek(handle.fileno(), 2**40, os.SEEK_SET)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        handle.close()
        raise LogError("another guard is writing to this log; give each one its own file") from error


def load_key() -> bytes | None:
    return os.environ[KEY_VARIABLE].encode() if os.environ.get(KEY_VARIABLE) else None


def _digest(entry: dict[str, Any], key: bytes | None) -> str:
    body = json.dumps({k: v for k, v in entry.items() if k != "hash"},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hmac.new(key, body, hashlib.sha256).hexdigest() if key else hashlib.sha256(body).hexdigest()


def verify(path: Path, key: bytes | None = None) -> tuple[int, str]:
    """Check the whole chain. Returns the number of entries and the head hash."""
    previous, count = START, 0
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            try:
                entry = json.loads(line)
                sequence, before, stored = entry["seq"], entry["prev"], entry["hash"]
            except (ValueError, KeyError, TypeError) as error:
                raise LogError(f"line {number}: not a log entry") from error
            if sequence != count + 1:
                raise LogError(f"line {number}: expected entry {count + 1}, found {sequence}")
            if before != previous:
                raise LogError(f"line {number}: does not follow the entry before it")
            if not hmac.compare_digest(str(stored), _digest(entry, key)):
                raise LogError(f"line {number}: content does not match its hash (changed, or wrong key)")
            previous, count = stored, sequence
    return count, previous


class AuditLog:
    def __init__(self, path: Path, key: bytes | None = None):
        self.key = key
        self.lock = threading.Lock()
        self.handle = path.open("a", encoding="utf-8", newline="\n")
        _lock(self.handle)
        try:
            # An existing log is checked first, so that a broken chain is never continued silently.
            self.count, self.head = verify(path, key)
        except LogError:
            self.handle.close()
            raise

    def write(self, event: str, **detail: Any) -> None:
        with self.lock:
            entry = {"seq": self.count + 1, "time": round(time.time(), 3), "event": event,
                     "detail": detail, "prev": self.head}
            entry["hash"] = _digest(entry, self.key)
            self.handle.write(json.dumps(entry, sort_keys=True) + "\n")
            self.handle.flush()
            self.count, self.head = entry["seq"], entry["hash"]

    def close(self) -> None:
        self.handle.close()
