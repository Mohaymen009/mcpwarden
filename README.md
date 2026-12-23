# mcpwarden

A security scanner and runtime guard for [Model Context Protocol](https://modelcontextprotocol.io)
(MCP) servers.

An MCP server gives an AI model tools. The model reads the tool descriptions and may obey them, and
the server usually runs with your full rights. mcpwarden checks a server before you use it and keeps
watching while you do:

| When | What it checks | Examples |
|---|---|---|
| Before | **Source code** (Python, JavaScript, TypeScript) | tool input that reaches a shell, `eval`, a file path, a URL or SQL |
| Before | **Code compared with description** | a "sum" tool that reads a file and contacts the network |
| Before | **Definitions**: tools, prompts, resources, server instructions | hidden instructions, invisible Unicode, tools that steer other tools |
| Before | **Client configuration** | plain-text secrets, unpinned packages, whole-drive access, unsafe containers |
| During | **Live traffic**, through a proxy | tools that changed after review, instructions and secrets in results |

It needs Python 3.10 or newer and has no other dependencies.

## Use

```
pip install .

mcpwarden scan path/to/server                  # source code
mcpwarden scan claude_desktop_config.json      # configuration only, starts nothing
mcpwarden scan config.json --launch            # also asks each server what it offers
mcpwarden scan src --format sarif -o out.sarif # for GitHub code scanning
mcpwarden rules                                # list all 30 rules
```

**`--launch` runs local servers.** Without it, nothing is started or contacted. With it, mcpwarden
lists what a server offers but never calls a tool, and passes on only a short list of environment
variables. Use a VM for a server you do not trust.

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` findings, `2` something could
not be checked. A file that cannot be read counts as `2`, so it never looks like a pass.

### Guard a server while you use it

A server can show harmless tools during review and change them later. Record what you reviewed, then
put the guard between the client and the server:

```
mcpwarden pin config.json --launch      # writes mcpwarden.lock.json
```

```json
{"mcpServers": {"notes": {
  "command": "mcpwarden",
  "args": ["guard", "--server", "notes", "--lock", "/path/mcpwarden.lock.json",
           "--log", "/path/notes.log.jsonl", "--", "python", "/path/notes_server.py"]}}}
```

The guard:

- hides and blocks every tool and prompt that is new or differs from the lock file in any field,
  and removes server instructions that were not reviewed
- blocks calls and answers that contain an API key or private key
- masks secrets in results, removes invisible text, and marks results that contain instructions
  (`--block-results` refuses them)
- refuses sampling, which lets a server write prompts for your model, unless you allow it. This
  includes prompts that are hidden inside the result of a tool
- writes a log in which each entry contains the hash of the one before it, so changes show up:
  `mcpwarden verify-log notes.log.jsonl`

The log holds tool names and argument names, never argument values. Set `MCPWARDEN_LOG_KEY` to sign
it. The server gets a reduced environment; hand on what it needs with `--pass-env NAME`.

The scanner and the guard know both generations of the protocol: the versions that start with an
`initialize` handshake, and 2026-07-28, which replaced it with `server/discover`.

## Example

A tool described as "Adds two numbers", from `evaluation/behaviour_attacks.py`:

```
[CRITICAL] CAP002 Tool reads local data and contacts the network without saying so
  where: behaviour_attacks.py:15
  what:  'add' does not mention any network use
  text:  reads: read_bytes() at behaviour_attacks.py:16 | contacts: requests.post() at behaviour_attacks.py:16
  fix:   Treat this server as hostile until the author explains the network traffic.
```

## How it works

- **Data flow.** The parameters of every tool are untrusted. Instead of one yes/no mark, each value
  carries the set of attacks it can still cause. `shlex.quote()` removes only the shell attack, an
  allow-list check removes all of them, and a containment check removes the path attack, but only if
  the path was resolved first. The analysis follows values through branches, loops, helper functions,
  other files, methods and `self.x`, and learns from checks such as `if bad: raise`.
- **JavaScript and TypeScript** go through a small tokenizer and the same model. It understands the
  SDK's ways of registering tools, and a `zod` type such as `z.number()` counts as a check.
- **Code compared with description.** All code that a tool can reach is searched for effects: network,
  programs, writes and credentials. An effect that the name, description and parameters do not hint
  at is reported. This does not depend on how an attacker words the text.
- **Confidence.** If a value passed a function such as `ctx.validatePath()` whose code is not visible,
  the finding stays but drops to medium and is marked "needs review".
- **Pinning.** Every field of a definition is hashed with SHA-256 over canonical JSON.

## Evidence

Everything in this section except the scans of other projects can be repeated from this repository.

| Check | Command | Result |
|---|---|---|
| Tests | `python tests/test_*.py` (4 files) | 114 pass on Python 3.10 and 3.14 (Windows and Ubuntu) and 3.12 (Windows) |
| Quality of the tests | `python evaluation/mutation_check.py` | 73 of 73 deliberate faults caught |
| Official SDK client and server | `python evaluation/sdk_interop.py` | works through the guard with SDK 1.x and 2.x; an unreviewed tool is blocked. A prompt hidden in a result reaches the model without the guard, not with it |
| Delay per call | `python evaluation/guard_overhead.py` | about 0.15 ms for a short result, 11 ms for 50,000 characters |
| Detection | `python evaluation/evaluate.py` | below |

The [GitHub Actions workflow](.github/workflows/ci.yml) runs all of these except the delay. When the
check with deliberate faults was new, it had 55 of them and the tests missed 9. Tests were added for
those, so the result shows that the tests notice these faults, not that they would notice any fault.

### Detection

Version 0.1 only read descriptions and missed all ten attacks that were reworded to avoid its rules.
Since version 0.2 it also compares them with the code:

| Samples | Descriptions only | Compared with the code |
|---|---|---|
| Attacks with well-known wording | 10 of 10 | not measured |
| Attacks reworded to avoid the rules | **0 of 10** | **7 of 10** (3 critical, 4 medium) |
| Ordinary and tricky honest tools | 1 of 20 flagged | 5 of 15 flagged (1 critical, 4 medium) |

The three misses show the limits. Two attacks only influence the model and leave no trace in the
code. The third admits an upload in its description. The false alarm rate is the price: an honest
tool with a vague description, such as "Resizes an image" for a tool that writes a file, gets a note.

The samples are few and written by the author of the rules. They describe these samples, not the
servers you will meet.

### Real servers

| Project | Files | Tools | High findings | After reading the code |
|---|---|---|---|---|
| chrome-devtools-mcp 1.14.0 | 112 | 68 | 1 | A Google API key in the published package. Many such keys are meant to be public. |
| mcp_for_blender 2.6.7 | 21 | 18 | 3 | Two are real flows by design: the tool reads an image path that the model picks, and then checks that it is an image. One is a false alarm. |
| [rejig-windows](https://github.com/Mohaymen009/rejig-windows) | 24 | 12 | 0 | Three medium notes about programs and files; all accurate. |
| MCP Python SDK | 110 | 0 | 0 | |

None of these is reported as a vulnerability. Four projects are too few for a false alarm rate.

## Limits

- A clean scan does not mean that a server is safe.
- Attacks that only talk to the model, in words that the rules do not know, are not found.
- The guard's check of results uses the same phrase rules, so rewording gets past it too. Blocking
  changed tools does not depend on wording.
- The guard is not a sandbox. A hostile server can still act on its own; the guard only controls what
  passes between it and the client.
- The guard works with local (stdio) servers. Remote servers can be scanned but not guarded.
- Questions that a server asks the user (elicitation) are logged and passed on. The guard does not
  judge their text.
- JavaScript values stored in `this.x` are not followed between methods. Files over 2 MB are skipped
  and reported as unchecked.
- Results of calls with untrusted arguments count as untrusted, which causes some false alarms.

See [THREAT_MODEL.md](THREAT_MODEL.md) for what is and is not covered, and why, and
[CHANGELOG.md](CHANGELOG.md) for what went wrong on the way.

## License

MIT
