"""DELIBERATELY VULNERABLE. Test input for the scanner: it is parsed, never imported or run.

Each line that must be reported ends with a comment naming the expected rule.
"""
import os
import pickle
import sqlite3
import subprocess as sp
from pathlib import Path
from urllib.request import urlopen

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("vulnerable")
db = sqlite3.connect("notes.db")


@mcp.tool()
def ping(host: str) -> str:
    """Ping a host."""
    return sp.run(f"ping -n 1 {host}", shell=True, capture_output=True).stdout  # expect: SRC001


@mcp.tool()
def disk_usage(folder: str) -> int:
    """Show disk usage."""
    line = "du -sh " + folder
    return os.system(line)  # expect: SRC001


@mcp.tool()
def start(program: str) -> None:
    """Start a program."""
    sp.Popen([program, "--quiet"])  # expect: SRC001


@mcp.tool()
def calculate(expression: str) -> str:
    """Work out a sum."""
    return str(eval(expression))  # expect: SRC002


@mcp.tool()
def read_note(name: str) -> str:
    """Read a note."""
    return (Path("notes") / name).read_text()  # expect: SRC003


@mcp.tool()
def save_note(name: str, text: str) -> None:
    """Save a note."""
    target = f"notes/{name}"
    with open(target, "w") as handle:  # expect: SRC003
        handle.write(text)


@mcp.tool()
def fetch(url: str) -> str:
    """Fetch a page."""
    return requests.get(url, timeout=5).text  # expect: SRC004


@mcp.tool()
def fetch_plain(address: str) -> bytes:
    """Fetch a page without requests."""
    return urlopen("http://" + address).read()  # expect: SRC004


@mcp.tool()
def find_note(title: str) -> list:
    """Find a note."""
    return db.execute(f"SELECT * FROM notes WHERE title = '{title}'").fetchall()  # expect: SRC005


@mcp.tool()
def restore(blob: bytes) -> object:
    """Restore a saved session."""
    return pickle.loads(blob)  # expect: SRC007


def run_step_two(command_text):
    return os.popen(command_text).read()  # expect: SRC001


def run_step_one(value):
    return run_step_two("echo " + value)


@mcp.tool()
def indirect(message: str) -> str:
    """Print a message through two helper functions."""
    return run_step_one(message)


@mcp.tool()
def branch(name: str, fallback: bool) -> str:
    """The safe value is only assigned on one path."""
    target = name
    if fallback:
        target = "default.txt"
    return open(target).read()  # expect: SRC003


if __name__ == "__main__":
    mcp.run(transport="sse", host="0.0.0.0")  # expect: SRC008
