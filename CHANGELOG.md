# Changelog

## 0.3.0

Support for protocol version 2026-07-28, which works without a handshake.

The first run on GitHub Actions installed version 2.4.1 of the MCP Python SDK, and the check against
the official SDK failed. The reason was harmless, a renamed import. Looking at the messages of the new
SDK then showed two ways around the guard of version 0.2:

- Server instructions now arrive in the answer to `server/discover`. The guard only looked at
  `initialize`, so unreviewed instructions reached the client.
- A server can now ask for sampling inside the result of a tool. The guard only refused the separate
  request that older versions use.

A third gap was older: the result of a long-running task arrives through `tasks/result` or
`tasks/get`, and the guard only checked three methods by name. It now checks every result unless it
knows its structure. The lesson is to list what is trusted, not what is checked.

Also new: clients are told not to keep lists of tools, resources whose text contains instructions are
hidden, answers with secrets are stopped, and low-level handlers of the new SDKs are analysed.

## 0.2.0

Data-flow analysis for Python, JavaScript and TypeScript, comparison of code and description, the
guard, and the log.
