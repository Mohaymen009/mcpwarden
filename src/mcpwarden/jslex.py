"""A tokenizer for JavaScript and TypeScript, with matched brackets.

It is not a full parser. It gets right the parts that break simple pattern matching: comments,
nested template strings, and telling a regular expression from a division.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterator


@dataclass(frozen=True)
class Token:
    kind: str  # id, num, str, tmpl, regex or punct
    text: str  # For str and regex: the value without its delimiters.
    line: int
    chunks: tuple[str, ...] = ()        # tmpl: the text between the ${...} parts
    inner: tuple["Stream", ...] = ()    # tmpl: the code of each ${...} part
    end_line: int = 0


@dataclass
class Stream:
    tokens: list[Token]
    pairs: dict[int, int] = field(default_factory=dict)   # opening position -> closing position
    opening: dict[int, int] = field(default_factory=dict)  # and the other way round

    def __post_init__(self) -> None:
        closing, stack = {")": "(", "]": "[", "}": "{"}, []
        for index, token in enumerate(self.tokens):
            if token.kind != "punct":
                continue
            if token.text in "([{":
                stack.append(index)
            elif token.text in closing and stack and self.tokens[stack[-1]].text == closing[token.text]:
                self.opening[index] = stack[-1]
                self.pairs[stack.pop()] = index

    def __len__(self) -> int:
        return len(self.tokens)

    def text(self, index: int) -> str:
        """The operator or name at a position; '' for literals, so they never match syntax."""
        if 0 <= index < len(self.tokens) and self.tokens[index].kind in ("id", "punct"):
            return self.tokens[index].text
        return ""

    def kind(self, index: int) -> str:
        return self.tokens[index].kind if 0 <= index < len(self.tokens) else ""

    def after(self, index: int) -> int:
        """The position after a token, or after the whole group if it opens one."""
        return self.pairs.get(index, index) + 1

    def split(self, start: int, end: int, separator: str) -> list[tuple[int, int]]:
        parts, begin, i = [], start, start
        while i < end:
            if self.text(i) == separator:
                parts.append((begin, i))
                begin = i + 1
            i = self.after(i)
        if begin < end:
            parts.append((begin, end))
        return parts

    def find(self, start: int, end: int, *texts: str) -> int:
        """Find an operator at this nesting level, or return -1."""
        i = start
        while i < end:
            if self.text(i) in texts:
                return i
            i = self.after(i)
        return -1


IDENTIFIER = re.compile(r"[A-Za-z_$\u0080-\uffff][\w$\u0080-\uffff]*")
NUMBER = re.compile(r"0[xXbBoO][\da-fA-F_]+n?|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?n?")
STRING = re.compile(r"'(?:[^'\\\n]|\\[\s\S])*'|\"(?:[^\"\\\n]|\\[\s\S])*\"")
REGEX = re.compile(r"/((?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+)/([a-z]*)")
PUNCTUATION = re.compile(
    r"\.\.\.|=>|===|!==|\*\*=|<<=|>>=|&&=|\|\|=|\?\?=|==|!=|<=|>=|&&|\|\||\?\?|\?\.(?!\d)|\+\+|--"
    r"|[-+*/%&|^]=|\*\*|<<|[{}()\[\];,<>+\-*/%&|^!~?:=.@#]")
SKIP = re.compile(r"[\s\ufeff]+|//[^\n]*|/\*[\s\S]*?(?:\*/|$)|^#![^\n]*")
ESCAPE = re.compile(r"\\(?:u\{([\da-fA-F]+)\}|u([\da-fA-F]{4})|x([\da-fA-F]{2})|(\r?\n)|([\s\S]))")
# After these words a slash starts a regular expression.
BEFORE_REGEX = {"return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else",
                "do", "await", "yield", "instanceof"}


def unescape(text: str) -> str:
    simple = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "b": "\b", "f": "\f", "v": "\v"}

    def replace(match: re.Match[str]) -> str:
        code = match.group(1) or match.group(2) or match.group(3)
        if code:
            value = int(code, 16)
            return chr(value) if value <= 0x10FFFF else ""
        return "" if match.group(4) else simple.get(match.group(5), match.group(5))

    return ESCAPE.sub(replace, text)


class _Lexer:
    def __init__(self, text: str):
        self.text = text
        self.position = 0
        self.line = 1

    def _advance(self, length: int) -> None:
        self.line += self.text.count("\n", self.position, self.position + length)
        self.position += length

    def run(self, nested: bool = False) -> list[Token]:
        """Read tokens to the end, or to the '}' that closes a template expression."""
        tokens: list[Token] = []
        depth = 0
        while self.position < len(self.text):
            skipped = SKIP.match(self.text, self.position)
            if skipped and skipped.end() > self.position:
                self._advance(skipped.end() - self.position)
                continue
            char, line = self.text[self.position], self.line
            if nested and char == "}" and depth == 0:
                return tokens
            if char == "`":
                tokens.append(self._template())
                continue
            kind, match = self._next(tokens[-1] if tokens else None)
            if match is None:
                self._advance(1)  # An unknown character, for example in JSX text.
                continue
            value = match.group(0)
            if value == "{":
                depth += 1
            elif value == "}":
                depth -= 1
            self._advance(len(value))
            if kind == "str":
                value = unescape(value[1:-1])
            elif kind == "regex":
                # A multi-line pattern anchors at every line, so its anchors prove nothing.
                value = match.group(1) if "m" not in match.group(2) else "." + match.group(1)
            tokens.append(Token(kind, value, line, end_line=self.line))
        return tokens

    def _next(self, previous: Token | None) -> tuple[str, re.Match[str] | None]:
        for kind, pattern in (("id", IDENTIFIER), ("num", NUMBER), ("str", STRING)):
            match = pattern.match(self.text, self.position)
            if match:
                return kind, match
        if self.text[self.position] == "/" and (
                previous is None or previous.text in BEFORE_REGEX and previous.kind == "id"
                or previous.kind == "punct" and previous.text not in (")", "]", "}")):
            match = REGEX.match(self.text, self.position)
            if match:
                return "regex", match
        return "punct", PUNCTUATION.match(self.text, self.position)

    def _template(self) -> Token:
        line = self.line
        self._advance(1)
        chunks, inner, begin = [], [], self.position
        while self.position < len(self.text):
            char = self.text[self.position]
            if char == "\\":
                self._advance(min(2, len(self.text) - self.position))
            elif char == "`":
                break
            elif self.text.startswith("${", self.position):
                chunks.append(unescape(self.text[begin:self.position]))
                self._advance(2)
                inner.append(Stream(self.run(nested=True)))
                self._advance(1)
                begin = self.position
            else:
                self._advance(1)
        chunks.append(unescape(self.text[begin:self.position]))
        self._advance(1)
        return Token("tmpl", "", line, tuple(chunks), tuple(inner), self.line)


def tokenize(text: str) -> Stream:
    return Stream(_Lexer(text).run())


def walk(stream: Stream) -> Iterator[Token]:
    for token in stream.tokens:
        yield token
        for inner in token.inner:
            yield from walk(inner)
