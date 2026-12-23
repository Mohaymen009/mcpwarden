# Threat model

## What is being protected

The person running an AI client: their files, credentials, conversations and accounts. An MCP server
usually runs with that person's full rights, and its tool descriptions go straight into the model's
context.

## Attackers

| Attacker | Goal | Covered by |
|---|---|---|
| Malicious server author | Make the model leak data or misuse other tools through metadata | MCP001 to MCP004, MCP008 |
| Author whose code does more than it says | Send data out behind a harmless description | CAP001 to CAP004 |
| Author who turns malicious after review | Change an approved tool | MCP009, MCP010, CFG002, guard |
| Someone who controls the tool's input, for example through a web page the model reads | Reach a shell, file or internal host through an honest but careless server | SRC001 to SRC005, SRC007, SRC009 |
| Server that wants to use the user's model | Send it a prompt, as a request or hidden in a result | guard (sampling is refused) |
| Someone who writes text that a tool returns | Give the model instructions, or combine tools to leak data | guard (known wording only), FLOW001 |
| Someone on the network | Read or change traffic | CFG004, SRC008 |
| Someone who can read the configuration | Steal credentials | CFG001, SRC006 |
| Someone who wants to hide what happened | Change the guard's log | hash chain, optional key |

## Trust boundaries

1. **Server to scanner.** Everything a server sends is untrusted. Lines have a size limit, requests
   time out, paging has an upper bound, and control characters are escaped before printing so that a
   description cannot send escape codes to the terminal.
2. **Scanner to report.** Secrets are masked, since reports end up in CI logs.
3. **Starting a server.** This is the only step that runs untrusted code. It needs `--launch`, and
   the server gets a reduced environment. That is not a sandbox: a started server can still read the
   user's files.
4. **Contacting a remote server.** Configured headers often hold a token. They are never sent over
   plain HTTP to another machine, and redirects are not followed, since a redirect would send the
   token to a host that the user did not choose.
5. **Server to client, through the guard.** Every message is parsed, checked and written again. The
   client therefore receives what was checked, even if its JSON parser treats duplicate keys
   differently. Answers must match a request that the client made, and count once.
   Results are checked by default: only the few kinds with a known structure are treated differently,
   so a new way to deliver a result does not become a way around the guard.
6. **Time.** The guard tells the client not to keep lists of tools (`ttlMs` is set to 0). Otherwise a
   list from yesterday could hide that a tool changed today.

## The log

| Change | Noticed by `verify-log` |
|---|---|
| Edit, remove, insert or reorder entries | yes |
| Rebuild the whole chain | only with `MCPWARDEN_LOG_KEY`, if the attacker does not have the key |
| Cut entries off the end | only with `--expect-head` and a head that was stored elsewhere |
| Delete the file | no |

A server that runs as the same user can delete the log or read the key from the guard's environment.
To rule that out, run the server as another user or in a container.

## Not covered

- Instructions in words that the rules do not know, in metadata or in results.
- A server that behaves differently when it recognises the scanner.
- Anything a server does on its own, without a message through the guard.
- Compiled servers and vulnerable dependencies.
