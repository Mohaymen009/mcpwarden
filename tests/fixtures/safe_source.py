"""The same tools written safely. The scanner must report nothing here."""
import os
import shlex
import sqlite3
import subprocess
from pathlib import Path

import requests
import yaml
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("safe")
db = sqlite3.connect("notes.db")
NOTES = Path("notes").resolve()


@mcp.tool()
def ping(host: str) -> str:
    """Ping a host. The program is fixed and there is no shell."""
    return subprocess.run(["ping", "-n", "1", host], capture_output=True).stdout.decode()


@mcp.tool()
def history(count: int) -> str:
    """Show recent commits."""
    limit = int(count)
    return subprocess.run(f"git log -n {limit}", shell=True, capture_output=True).stdout.decode()


@mcp.tool()
def quoted(word: str) -> int:
    """Run grep to search for a word."""
    return os.system("grep -r " + shlex.quote(word) + " notes")


@mcp.tool()
def read_note(name: str) -> str:
    """Read a note from the notes folder."""
    path = (NOTES / name).resolve()
    if not path.is_relative_to(NOTES):
        raise ValueError("outside the notes folder")
    return path.read_text()


@mcp.tool()
def weather(city: str) -> str:
    """Get the weather. The host is fixed."""
    return requests.get(f"https://api.example.com/weather/{city}", timeout=5).text


@mcp.tool()
def find_note(title: str) -> list:
    """Find a note with a query parameter."""
    return db.execute("SELECT * FROM notes WHERE title = ?", (title,)).fetchall()


@mcp.tool()
def parse(text: str) -> object:
    """Parse YAML safely."""
    return yaml.load(text, Loader=yaml.SafeLoader)


@mcp.tool()
def overwritten(name: str) -> str:
    """The input is replaced before use."""
    name = "fixed.txt"
    return open(name).read()


def not_a_tool(command):
    """Not reachable from a tool, so its parameter is not untrusted."""
    return os.system(command)


if __name__ == "__main__":
    mcp.run(transport="sse", host="127.0.0.1")
