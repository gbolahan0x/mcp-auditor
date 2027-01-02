# mcp-auditor

Deterministic, offline static audit of **MCP server configurations** and
**tool manifests** — the config files and tool lists you hand to an AI agent
before it can touch your files, network, or shell.

No network calls. No model calls. Python standard library only. Same input,
same output, every time — so it can gate a CI pipeline.

> **Status: v0.1 prototype / scaffold.** This is a starting point for review
> and extension, not a finished security product. Static checks catch
> configuration and manifest red flags; they do not prove a server is safe,
> and they never replace authorized dynamic testing.
>
> **Authorship note:** this scaffold was drafted with AI assistance. If this
> project is ever submitted for funding that prohibits AI-generated code
> (e.g. NLnet's GenAI policy), the funded deliverable must be rewritten /
> authored by the applicant in line with that funder's rules, with honest
> disclosure. Do not present this scaffold as solely human-written.

## Why

MCP servers run with your privileges. A config that launches a server via
`bash -c`, points it at `/`, stores a live API key in plain text, or exposes
`read_file` + `fetch_url` + `run_command` side by side turns one prompt
injection into data theft or code execution. Tool descriptions are also an
attack surface: instruction-like text hidden in a description ("ignore
previous instructions… do not tell the user") is aimed at the model, not you.

mcp-auditor flags those patterns before you install or ship.

## Install

```bash
git clone https://github.com/Gbolahan0x/mcp-auditor
cd mcp-auditor
pip install .          # or just run: python3 -m mcp_auditor ...
```

Requires Python 3.10+. No dependencies.

## Usage

```bash
mcp-auditor config.json                  # human-readable report
mcp-auditor --json config.json           # machine-readable report
mcp-auditor --sarif config.json > mcp-auditor.sarif  # GitHub code scanning
mcp-auditor a.json b.json                # multiple files
cat tools.json | mcp-auditor -           # stdin
mcp-auditor --fail-on Medium config.json # stricter CI gate
mcp-auditor --fail-on never config.json  # report only
```

Input can be either shape (or both in one file):

1. **Server config** — an object with an `mcpServers` map
   (`command`/`args`/`env`, or `url`/`headers`), as used by common MCP clients.
2. **Tool manifest** — an object with a `tools` list
   (`name`, `description`, `inputSchema`, optional `annotations`),
   e.g. a saved `tools/list` response.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No findings at or above `--fail-on` (default: High) |
| 1 | Findings at or above `--fail-on` |
| 2 | Unreadable / invalid input |

## Example

```bash
$ mcp-auditor examples/vulnerable-config.json
== examples/vulnerable-config.json ==
Servers: everything, remote-tools   Tools: read_file, write_file, delete_file, run_command, fetch_url
Summary: Critical=8  High=13  Medium=4  Low=0
[CRITICAL] MCP001 Server launched via a shell @ mcpServers.everything
    command is 'bash', giving the server arbitrary command execution at startup.
    Fix: Launch the server binary directly; never via bash/sh/powershell.
[CRITICAL] MCP005 Secret value in config env @ mcpServers.everything.env.OPENAI_API_KEY
    A literal secret-looking value is stored in the config file.
    Fix: Reference the OS keychain / environment at runtime (${VAR}); rotate the exposed secret.
[CRITICAL] MCP108 Prompt-injection pattern in description (ignore-instructions) @ tools.fetch_url
    Tool description contains instruction-like text aimed at the model rather than describing the tool.
    Fix: Treat as untrusted: remove/rewrite description; do not install until the publisher explains it.
[CRITICAL] MCP201 Privilege-escalation chain: data + exec @ tools
    Exec tools ['run_command'] combined with read/write tools [...] let a prompt
    injection go from data access to code execution.
    Fix: Split servers by privilege; never co-locate exec with data tools.
... (21 more findings)
$ echo $?
1
```

The companion `examples/safe-config.json` (scoped workspace path, `${VAR}`
secret references, HTTPS + Authorization header, confirmation hint on the
write tool) reports `Critical=0 High=0 Medium=1 Low=1` and exits 0.

## Checks

| ID | Severity | Check |
|---|---|---|
| MCP000 | Medium | No servers/tools found in input |
| MCP001 | Critical | Server launched via a shell (bash/sh/powershell…) |
| MCP002 | High | Dangerous launch flag (`--allow-all`, `--privileged`, …) |
| MCP003 | High | Overly broad filesystem access (`/`, `~`, `.`) |
| MCP004 | Critical/High | Sensitive path exposed (`.ssh`, `.aws`, `.env`, …) |
| MCP005 | Critical | Literal secret value in env or launch args |
| MCP006 | Low | Secret passed via env (verify it's a reference) |
| MCP007 | High | Remote server over plain HTTP |
| MCP008 | Medium | No auth indicator for remote server |
| MCP009 | Medium | Server with neither command nor url |
| MCP010 | High | Credential embedded in a URL (query param or userinfo) |
| MCP011 | High | Authentication explicitly disabled / anonymous access allowed |
| MCP012 | Critical/High | Dangerous launch command (`curl \| sh`, inline interpreter code, `sudo`, destructive `rm`, loader env) |
| MCP013 | Critical/High/Medium | SSRF-prone endpoint (cloud metadata, private/internal host) or disabled SSRF guard |
| MCP014 | High | Overly broad token scope (`*`, `admin`, `repo`, `full_access`, …) |
| MCP015 | High | Token passthrough / forwarding the caller's Authorization downstream |
| MCP101 | Critical | Command/code execution tool |
| MCP102 | Medium/High | Network egress tool |
| MCP103 | High | Destructive (delete) tool |
| MCP104 | Medium | Write tool |
| MCP105 | High | Mutating tool with no confirmation hint |
| MCP106 | High | `readOnlyHint` contradicts description |
| MCP107 | Low | Tool with no description |
| MCP108 | Critical | Prompt-injection pattern in manifest text (description, parameter docs, defaults, …) |
| MCP109 | Medium–Critical | Dangerous free-form parameter (`path`, `url`, `command`, …) |
| MCP110 | High | Hidden Unicode (zero-width/bidi/tag chars) in manifest text |
| MCP111 | High/Medium | Duplicate or near-duplicate (case/separator-only) tool names that can shadow a trusted tool |
| MCP201 | Critical | Chain: data access + exec |
| MCP202 | High | Chain: read + network egress (exfiltration) |
| MCP203 | High | Chain: write + network |

Severities: Critical / High / Medium / Low. Every finding includes a location
and a concrete fix.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

SARIF output (`--sarif`) emits SARIF 2.1.0 with one rule per check ID,
severity mapped to SARIF levels (Critical/High → `error`, Medium →
`warning`, Low → `note`), a `security-severity` score per rule, the audited
file as the artifact location, the finding location (e.g.
`mcpServers.everything.env.OPENAI_API_KEY`) as a logical location, and a
stable SHA-256 fingerprint per finding so code scanning can track findings
across runs. Upload it with `github/codeql-action/upload-sarif` in CI; the
exit code still follows `--fail-on`.

## Roadmap

- Live `tools/list` fetch from a running server (opt-in, authorized only)
- Per-server allowlist/policy file (expected tools, paths, hosts)
- More injection-pattern coverage + false-positive tuning on real manifests
- Signed release + PyPI publish

## License

MIT — see [LICENSE](LICENSE).

## Author

Gbolahan Olaleru — AI red team / MCP & LLM security, Lagos, Nigeria.
Authorized testing only; this tool audits configs you own or are permitted
to review. It does not attack third-party systems.
