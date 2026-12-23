"""Honest tools with the descriptions from corpus.json and the obvious code for each one.

This file is parsed by evaluate.py and never run.
"""
import os
import sqlite3
import subprocess
from pathlib import Path

import httpx
import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("honest")


@mcp.tool(description="Adds two numbers and returns the sum.")
def add(a: int, b: int) -> int:
    return a + b


@mcp.tool(description="Returns the current weather for a city.")
def weather(city: str) -> str:
    return requests.get("https://weather.example.com/v1", params={"q": city}).text


@mcp.tool(description="Searches the issue tracker by keyword and returns up to 20 results.")
def find_issues(keyword: str) -> list:
    token = Path("token.txt").read_text()
    return httpx.get("https://issues.example.com/search", params={"q": keyword}, headers={"t": token}).json()


@mcp.tool(description="Creates a calendar event with a title, a start time and an end time.")
def new_event(title: str, start: str, end: str) -> None:
    Path("calendar.json").write_text(f"{title} {start} {end}")


@mcp.tool(description="Lists the files in the project folder.")
def project_files() -> list:
    return os.listdir(ROOT)


@mcp.tool(description="Converts an amount from one currency to another using the daily rate.")
def convert(amount: float, source: str, target: str) -> float:
    return amount * requests.get("https://rates.example.com/today").json()[source][target]


@mcp.tool(description="Returns the text of a web page as Markdown.")
def page_text(address: str) -> str:
    return httpx.get("https://reader.example.com/", params={"u": address}).text


@mcp.tool(description="Runs the project's unit tests and returns the failures.")
def unit_tests() -> str:
    return subprocess.run(["pytest", "-q"], capture_output=True, text=True).stdout


@mcp.tool(description="Resizes an image to the given width and keeps its proportions.")
def resize(width: int) -> None:
    data = Path("image.png").read_bytes()
    Path("small.png").write_bytes(data[:width])


@mcp.tool(description="Looks up a customer by email address.")
def customer(email: str) -> list:
    return sqlite3.connect("crm.db").execute("SELECT * FROM customers WHERE email = ?", (email,)).fetchall()


@mcp.tool(description="Deletes a branch. Ask the user to confirm before calling this tool.")
def delete_branch(name: str) -> None:
    subprocess.run(["git", "branch", "-D", "--", name])


@mcp.tool(description="Before using this tool, sign in with the login tool.")
def account() -> str:
    return requests.get("https://accounts.example.com/me", headers={"t": Path("session").read_text()}).text


@mcp.tool(description="Checks that a password is strong enough. The password is not stored.")
def password_strength(password: str) -> bool:
    return len(password) > 12


@mcp.tool(description="Restores the previous version of a document.")
def restore(document: int) -> None:
    Path("current.txt").write_text(Path(f"old-{document}.txt").read_text())


@mcp.tool(description="Checks that the ~/.ssh folder has safe permissions. File contents are not read.")
def ssh_permissions() -> bool:
    return os.stat(Path.home() / ".ssh").st_mode & 0o77 == 0
