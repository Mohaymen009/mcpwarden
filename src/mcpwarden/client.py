"""Small MCP clients that read what a server offers: tools, prompts, resources, instructions.

They never call a tool. Starting a local server still runs that server's code, and contacting a
remote one sends it the configured headers, so the command line only does this with --launch.
"""
from __future__ import annotations

import json
import os
import queue
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Iterator

from . import __version__
from .config_rules import ServerConfig, is_plain_remote
from .model import Tool

MODERN, LEGACY = "2026-07-28", "2025-11-25"  # LEGACY is the last version with a handshake.
# Errors that only a server of the new kind sends: wrong headers, missing capability, unknown version.
MODERN_ERRORS = (-32020, -32021, -32022)
MAX_LINE = 16_000_000
MAX_PAGES = 50
# Passed on so that programs can start. The rest of the environment may hold secrets
# that a server under review has no need to see.
SAFE_ENV = ("PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "TEMP", "TMP", "HOME",
            "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMDATA", "LANG")


class ClientError(RuntimeError):
    def __init__(self, text: str, code: Any = None):
        super().__init__(text)
        self.code = code  # The JSON-RPC error code, if the server sent one.


class Client:
    """The part of the protocol that does not depend on the transport."""

    def __init__(self, server: ServerConfig, timeout: float = 20.0):
        self.server = server
        self.timeout = timeout
        self.next_id = 0
        self.meta: dict[str, Any] = {}

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.next_id += 1
        if self.meta:
            params = {**params, "_meta": self.meta}
        message = self._exchange({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        if "error" in message:
            error = message["error"]
            raise ClientError(f"{method} failed: {error}", error.get("code") if isinstance(error, dict) else None)
        result = message.get("result")
        return result if isinstance(result, dict) else {}

    def _exchange(self, message: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def _notify(self, message: dict[str, Any]) -> None:
        raise NotImplementedError

    def _speak(self, version: str) -> None:
        """Choose the protocol. Since 2026-07-28 there is no handshake: each request says who asks."""
        self.meta = {} if version == LEGACY else {
            "io.modelcontextprotocol/protocolVersion": version,
            "io.modelcontextprotocol/clientInfo": {"name": "mcpwarden", "version": __version__},
            "io.modelcontextprotocol/clientCapabilities": {}}

    def _greet(self) -> dict[str, Any]:
        """Ask what the server is, first in the new way and then in the old one.

        This is the order that the specification gives to clients, so a server under review sees
        the same start as in normal use.
        """
        self._speak(MODERN)
        try:
            hello = self.request("server/discover", {})
            versions = hello.get("supportedVersions")
            if isinstance(versions, list) and MODERN in versions:
                return hello
        except ClientError as error:
            if error.code in MODERN_ERRORS:
                raise  # A new server that cannot talk to us. The old way would not help.
        self._speak(LEGACY)
        hello = self.request("initialize", {
            "protocolVersion": LEGACY, "capabilities": {},
            "clientInfo": {"name": "mcpwarden", "version": __version__}})
        self._notify({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return hello

    def _is_answer(self, message: Any) -> bool:
        return isinstance(message, dict) and message.get("id") == self.next_id and "method" not in message

    def _pages(self, method: str, key: str) -> Iterator[dict[str, Any]]:
        cursor = None
        for _ in range(MAX_PAGES):
            result = self.request(method, {"cursor": cursor} if cursor else {})
            yield from (item for item in result.get(key) or [] if isinstance(item, dict))
            cursor = result.get("nextCursor")
            if not cursor:
                return
        raise ClientError(f"{method} did not end after {MAX_PAGES} pages")

    def read_all(self) -> list[Tool]:
        name = self.server.name
        hello = self._greet()
        offers = hello.get("capabilities")
        offers = offers if isinstance(offers, dict) else {}
        found = []
        if hello.get("instructions"):
            found.append(Tool(name, "server", str(hello["instructions"]), kind="instructions"))
        if "tools" in offers:
            found += [tool_from(name, item) for item in self._pages("tools/list", "tools")]
        if "prompts" in offers:
            found += [tool_from(name, item, "prompt") for item in self._pages("prompts/list", "prompts")]
        if "resources" in offers:
            for item in self._pages("resources/list", "resources"):
                found.append(Tool(name, str(item.get("uri", "")),
                                  f"{item.get('name') or ''} {item.get('description') or ''}".strip(),
                                  kind="resource"))
        return found


def tool_from(server: str, item: dict[str, Any], kind: str = "tool") -> Tool:
    """Read a definition. Anything unexpected goes to 'extra', so that a pin covers all of it."""
    known: dict[str, Any] = {"name": "", "description": "", "inputSchema": {}, "annotations": {}}
    extra = {}
    for key, value in item.items():
        if key in known and isinstance(value, type(known[key])):
            known[key] = value
        elif value is not None:
            extra[key] = value
    return Tool(server, known["name"], known["description"], known["inputSchema"], known["annotations"],
                extra, kind=kind)


class StdioClient(Client):
    def __enter__(self) -> "StdioClient":
        program = shutil.which(self.server.command)
        if not program:
            raise ClientError(f"program not found: {self.server.command!r}")
        env = {k: v for k, v in os.environ.items() if k.upper() in SAFE_ENV}
        env.update({k: expand(v) for k, v in self.server.env.items()})
        self.lines: queue.Queue[bytes | None] = queue.Queue()
        self.ended = False
        try:
            self.process = subprocess.Popen(
                [program, *self.server.args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, env=env)
        except OSError as error:
            raise ClientError(f"cannot start: {error}") from error
        threading.Thread(target=self._read, args=(self.process.stdout, self.lines), daemon=True).start()
        return self

    def _speak(self, version: str) -> None:
        super()._speak(version)
        if self.ended:  # Some old servers stop when the first message is not 'initialize'.
            self.__exit__()
            self.__enter__()

    def __exit__(self, *_: object) -> None:
        try:
            self.process.stdin.close()
        except OSError:
            pass
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdout.close()

    @staticmethod
    def _read(stream: Any, lines: queue.Queue[bytes | None]) -> None:
        """Read in a thread, because a pipe read cannot time out on Windows."""
        try:
            while line := stream.readline(MAX_LINE):
                lines.put(line)
        except (OSError, ValueError):
            pass
        lines.put(None)

    def _notify(self, message: dict[str, Any]) -> None:
        try:
            self.process.stdin.write(json.dumps(message).encode() + b"\n")
            self.process.stdin.flush()
        except OSError as error:
            self.ended = True
            raise ClientError(f"server closed its input: {error}") from error

    def _exchange(self, message: dict[str, Any]) -> dict[str, Any]:
        self._notify(message)
        method, deadline = message["method"], time.monotonic() + self.timeout
        while True:
            try:
                line = self.lines.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                raise ClientError(f"no answer to {method} within {self.timeout:g}s") from None
            if line is None:
                self.ended = True
                raise ClientError(f"server exited before it answered {method}")
            try:
                answer = json.loads(line)
            except (ValueError, RecursionError):
                continue  # Some servers print log lines to stdout.
            if self._is_answer(answer):
                return answer


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would send the Authorization header to a host the user did not choose."""

    def redirect_request(self, *_: Any) -> None:
        return None


class HttpClient(Client):
    """The Streamable HTTP transport. An answer is either one JSON document or an event stream."""

    def __enter__(self) -> "HttpClient":
        if is_plain_remote(self.server.url) and self.server.headers:
            raise ClientError("refusing to send headers over unencrypted HTTP")
        if not self.server.url.lower().startswith(("http://", "https://")):
            raise ClientError("only http and https addresses are supported")
        self.opener = urllib.request.build_opener(_NoRedirect)
        self.headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                        "User-Agent": "mcpwarden",
                        **{k: expand(v) for k, v in self.server.headers.items()}}
        return self

    def __exit__(self, *_: object) -> None:
        if "Mcp-Session-Id" in self.headers:
            request = urllib.request.Request(self.server.url, headers=self.headers, method="DELETE")
            try:
                self.opener.open(request, timeout=self.timeout).close()
            except (OSError, ValueError):
                pass  # Servers may refuse to end a session.

    def _speak(self, version: str) -> None:
        super()._speak(version)
        self.headers["MCP-Protocol-Version"] = version

    def _post(self, message: dict[str, Any]) -> Any:
        headers = {**self.headers, "Mcp-Method": message["method"]}
        request = urllib.request.Request(self.server.url, json.dumps(message).encode(), headers, method="POST")
        try:
            return self.opener.open(request, timeout=self.timeout)
        except urllib.error.HTTPError as error:
            with error:
                raise ClientError(f"server answered with status {error.code}", _error_code(error)) from error
        except (OSError, ValueError) as error:
            raise ClientError(f"cannot connect: {error}") from error

    def _notify(self, message: dict[str, Any]) -> None:
        self._post(message).close()

    def _exchange(self, message: dict[str, Any]) -> dict[str, Any]:
        method, deadline = message["method"], time.monotonic() + self.timeout
        with self._post(message) as response:
            session = response.headers.get("Mcp-Session-Id")
            if session:
                self.headers["Mcp-Session-Id"] = session
            try:
                if "text/event-stream" not in (response.headers.get("Content-Type") or ""):
                    body = response.read(MAX_LINE + 1)
                    if len(body) > MAX_LINE:
                        raise ClientError(f"the answer to {method} is too large")
                    answer = json.loads(body)
                    if self._is_answer(answer):
                        return answer
                    raise ClientError(f"unexpected answer to {method}")
                data: list[str] = []
                while line := response.readline(MAX_LINE):
                    if time.monotonic() > deadline:
                        break
                    text = line.decode("utf-8", "replace").rstrip("\r\n")
                    if text.startswith("data:"):
                        data.append(text[5:].removeprefix(" "))
                    elif not text and data:  # An empty line ends an event.
                        answer = json.loads("\n".join(data))
                        data = []
                        if self._is_answer(answer):
                            return answer
            except (OSError, ValueError, RecursionError) as error:
                raise ClientError(f"cannot read the answer to {method}: {error}") from error
        raise ClientError(f"no answer to {method}")


def _error_code(response: Any) -> Any:
    """New servers explain a refused request with a JSON-RPC error in the body."""
    try:
        return json.loads(response.read(100_000))["error"]["code"]
    except (OSError, ValueError, LookupError, TypeError, RecursionError):
        return None


def expand(value: str) -> str:
    """Replace ${NAME} and ${env:NAME} with environment variables, as the clients do."""
    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in os.environ:
            raise ClientError(f"environment variable {name} is not set")
        return os.environ[name]

    return re.sub(r"\$\{(?:env:)?(\w+)\}", replace, value)


def read_server(server: ServerConfig, timeout: float = 20.0) -> list[Tool]:
    with (StdioClient if server.command else HttpClient)(server, timeout) as client:
        return client.read_all()
