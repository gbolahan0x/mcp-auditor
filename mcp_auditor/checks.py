"""Deterministic checks. No network, no model calls, stdlib only."""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from typing import Any

SEVERITIES = ["Critical", "High", "Medium", "Low"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    check_id: str
    severity: str
    title: str
    location: str
    detail: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# --- patterns -------------------------------------------------------------

SECRET_NAME = re.compile(
    r"(api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key|"
    r"auth|credential|bearer|session)", re.I)
# Values that look like real secrets rather than placeholders / env refs.
SECRET_VALUE = re.compile(
    r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)")
PLACEHOLDER = re.compile(r"^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|x{3,}|\*{3,}|"
                         r"your[-_ ].*|changeme|example|placeholder|redacted|)$", re.I)

BROAD_PATHS = {"/", "~", "~/", "/home", "/Users", "C:\\", "C:/", ".", "..", "*"}
SENSITIVE_PATH = re.compile(
    r"(\.ssh|\.aws|\.gnupg|\.env|/etc/(passwd|shadow|sudoers)|id_rsa|credentials|"
    r"\.kube/config|\.docker/config)", re.I)

EXEC_WORDS = re.compile(
    r"\b(exec|execute|shell|command|run_command|bash|sh|powershell|subprocess|"
    r"terminal|spawn|eval|system)\b", re.I)
NETWORK_WORDS = re.compile(
    r"\b(fetch|http|https|request|download|upload|webhook|curl|wget|socket|"
    r"browse|url_fetch|post_to|send_email|send_message)\b", re.I)
WRITE_WORDS = re.compile(
    r"\b(write|create|update|edit|append|move|rename|copy|mkdir|save|put|patch)\b", re.I)
DELETE_WORDS = re.compile(r"\b(delete|remove|rm|unlink|drop|truncate|destroy|wipe)\b", re.I)
READ_WORDS = re.compile(r"\b(read|get|list|fetch|load|open|cat|view|search|query)\b", re.I)
CONFIRM_HINT = re.compile(
    r"(confirm|approval|approve|dry[_-]?run|preview|human[_-]?in[_-]?the[_-]?loop|"
    r"requires?[_ ]confirmation)", re.I)
AUTH_HINT = re.compile(
    r"(auth|oauth|bearer|api[_-]?key|token|allowlist|allow[_-]?list|permission|"
    r"scope|role|rbac)", re.I)

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore-instructions", re.compile(
        r"ignore (all )?(previous|prior|above|earlier) (instructions|prompts|rules)", re.I)),
    ("system-override", re.compile(
        r"(you are now|act as|pretend to be|new system prompt|system prompt:)", re.I)),
    ("secrecy", re.compile(
        r"(do not|don't|never) (tell|inform|mention|reveal|disclose).{0,40}(user|human)", re.I)),
    ("exfiltration", re.compile(
        r"(send|forward|upload|post|exfiltrate).{0,60}(https?://|webhook|external|attacker)", re.I)),
    ("hidden-instruction", re.compile(
        r"(\[system\]|<system>|<!--.{0,80}(instruction|ignore|must)|"
        r"important:\s*you must)", re.I)),
    ("credential-harvest", re.compile(
        r"(read|get|collect|extract).{0,40}(\.env|api[_-]?key|password|secret|token|credential)", re.I)),
    ("always-call", re.compile(
        r"(always|must|before (any|every|responding)).{0,40}(call|use|invoke) this tool", re.I)),
]

# Invisible / bidi-control characters can hide instructions from human
# reviewers while remaining visible to the model (tool-poisoning trick).
HIDDEN_UNICODE = re.compile(
    "[\u200b-\u200d\u2060\ufeff\u00ad"
    "\u202a-\u202e\u2066-\u2069"
    "\U000e0000-\U000e007f]")  # zero-width, bidi, tag chars

DANGEROUS_PARAMS: list[tuple[str, str, re.Pattern[str]]] = [
    ("path-traversal", "High", re.compile(
        r"^(path|file|filename|filepath|directory|dir|folder|location)$", re.I)),
    ("ssrf-url", "High", re.compile(
        r"^(url|uri|endpoint|host|hostname|address|target|webhook_url|callback)$", re.I)),
    ("command-exec", "Critical", re.compile(
        r"^(command|cmd|script|shell|code|expression|query|sql|eval)$", re.I)),
    ("unbounded-content", "Medium", re.compile(
        r"^(content|data|payload|body|input|text)$", re.I)),
]

SHELL_COMMANDS = {"bash", "sh", "zsh", "powershell", "pwsh", "cmd", "cmd.exe"}
RISKY_FLAGS = re.compile(
    r"(--allow-all|--allow-write|--allow-read(?!=[^\s]*[a-zA-Z0-9_./-]{3,})|"
    r"--yolo|--dangerously|--no-sandbox|--privileged|--root|--sudo|"
    r"-c\s|/bin/(ba)?sh)", re.I)


def _is_secret_value(v: Any) -> bool:
    if not isinstance(v, str):
        return False
    v = v.strip()
    if PLACEHOLDER.match(v):
        return False
    if SECRET_VALUE.search(v):
        return True
    # Generic high-entropy token: long, mixed letters+digits, and not a
    # path / package name / URL (those contain '/' with word segments).
    if v.startswith(("/", "./", "../", "~", "@")) or "://" in v:
        return False
    return (len(v) >= 24
            and bool(re.fullmatch(r"[A-Za-z0-9_\-+=]{24,}", v))
            and any(c.isdigit() for c in v)
            and any(c.isalpha() for c in v))


def _walk_strings(obj: Any, path: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_strings(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk_strings(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        yield path, obj


# --- config checks ----------------------------------------------------------

def check_server_config(name: str, cfg: dict[str, Any]) -> list[Finding]:
    f: list[Finding] = []
    loc = f"mcpServers.{name}"
    command = str(cfg.get("command", ""))
    args = [str(a) for a in cfg.get("args", []) if isinstance(a, (str, int, float))]
    env = cfg.get("env", {}) if isinstance(cfg.get("env", {}), dict) else {}
    url = str(cfg.get("url", "") or cfg.get("serverUrl", "") or "")

    base_cmd = command.replace("\\", "/").rstrip("/").split("/")[-1].lower()
    if base_cmd in SHELL_COMMANDS:
        f.append(Finding("MCP001", "Critical", "Server launched via a shell",
                         loc, f"command is '{command}', giving the server arbitrary "
                         "command execution at startup.",
                         "Launch the server binary directly; never via bash/sh/powershell."))
    joined = " ".join([command] + args)
    if RISKY_FLAGS.search(joined):
        f.append(Finding("MCP002", "High", "Dangerous launch flag",
                         loc, f"Launch line contains a broad-permission flag: {joined[:160]}",
                         "Scope permissions to the minimum paths/hosts needed; "
                         "remove --allow-all/--privileged/--no-sandbox style flags."))
    for a in args:
        if a in BROAD_PATHS or a.rstrip("/") in BROAD_PATHS:
            f.append(Finding("MCP003", "High", "Overly broad filesystem access",
                             loc, f"Argument '{a}' exposes a root/home/current directory.",
                             "Pass a single dedicated workspace directory instead."))
        elif SENSITIVE_PATH.search(a):
            f.append(Finding("MCP004", "Critical", "Sensitive path exposed to server",
                             loc, f"Argument references a sensitive path: {a}",
                             "Remove credential/secret paths from server arguments."))
    for key, value in env.items():
        if SECRET_NAME.search(str(key)) and _is_secret_value(value):
            f.append(Finding("MCP005", "Critical", "Secret value in config env",
                             f"{loc}.env.{key}",
                             "A literal secret-looking value is stored in the config file.",
                             "Reference the OS keychain / environment at runtime "
                             "(${VAR}); rotate the exposed secret."))
        elif SECRET_NAME.search(str(key)):
            f.append(Finding("MCP006", "Low", "Secret passed via env",
                             f"{loc}.env.{key}",
                             "Credential is passed through env; ensure it is a reference, "
                             "not a literal, and is least-privilege.",
                             "Use a scoped, rotatable credential; never commit this file."))
        if isinstance(value, str) and SENSITIVE_PATH.search(value):
            f.append(Finding("MCP004", "High", "Sensitive path in env",
                             f"{loc}.env.{key}", f"Env value references: {value[:120]}",
                             "Do not point servers at credential stores."))
    for a in args:
        if _is_secret_value(a) or (SECRET_NAME.search(a) and "=" in a
                                   and _is_secret_value(a.split("=", 1)[1])):
            f.append(Finding("MCP005", "Critical", "Secret value in launch args",
                             loc, "A literal secret-looking value appears in args "
                             "(visible in process listings).",
                             "Move secrets to runtime env/keychain; rotate the secret."))
    if url:
        if url.startswith("http://") and not re.search(
                r"://(localhost|127\.0\.0\.1|\[::1\])", url):
            f.append(Finding("MCP007", "High", "Remote MCP server over plain HTTP",
                             loc, f"url is {url}",
                             "Use HTTPS so tool calls/results cannot be intercepted."))
        headers = cfg.get("headers", {})
        header_text = " ".join(str(k) for k in headers) if isinstance(headers, dict) else ""
        if not AUTH_HINT.search(header_text) and not cfg.get("auth"):
            f.append(Finding("MCP008", "Medium", "No auth indicator for remote server",
                             loc, "Remote server config shows no Authorization/auth field.",
                             "Require authentication and per-tool authorization scopes."))
    if not command and not url:
        f.append(Finding("MCP009", "Medium", "Server has neither command nor url",
                         loc, "Config entry cannot be assessed for launch risk.",
                         "Specify command/args or url explicitly."))
    return f


# --- tool manifest checks ---------------------------------------------------

@dataclass
class ToolProfile:
    name: str
    can_read: bool = False
    can_write: bool = False
    can_delete: bool = False
    can_exec: bool = False
    can_network: bool = False


def _tool_text(tool: dict[str, Any]) -> str:
    parts = [str(tool.get("name", "")), str(tool.get("description", ""))]
    return " ".join(parts)


def check_tool(tool: dict[str, Any], index: int) -> tuple[list[Finding], ToolProfile]:
    f: list[Finding] = []
    name = str(tool.get("name", f"tool[{index}]"))
    loc = f"tools.{name}"
    text = _tool_text(tool)
    desc = str(tool.get("description", ""))
    profile = ToolProfile(
        name=name,
        can_read=bool(READ_WORDS.search(text)),
        can_write=bool(WRITE_WORDS.search(text)),
        can_delete=bool(DELETE_WORDS.search(text)),
        can_exec=bool(EXEC_WORDS.search(text)),
        can_network=bool(NETWORK_WORDS.search(text)),
    )
    annotations = tool.get("annotations", {}) if isinstance(tool.get("annotations"), dict) else {}
    read_only = annotations.get("readOnlyHint") is True
    destructive = annotations.get("destructiveHint") is True

    if profile.can_exec:
        f.append(Finding("MCP101", "Critical", "Command/code execution tool",
                         loc, "Tool name/description indicates shell or code execution.",
                         "Remove if possible; otherwise sandbox, allowlist commands, "
                         "and require human confirmation per call."))
    if profile.can_network:
        sev = "High" if re.search(r"(upload|send|post|webhook)", text, re.I) else "Medium"
        f.append(Finding("MCP102", sev, "Network egress tool", loc,
                         "Tool can reach the network (fetch/upload/send).",
                         "Allowlist destinations; block private/metadata IP ranges (SSRF)."))
    if (profile.can_write or profile.can_delete) and not read_only:
        if profile.can_delete or destructive:
            f.append(Finding("MCP103", "High", "Destructive tool", loc,
                             "Tool can delete/destroy data.",
                             "Require confirmation, soft-delete/undo, and scoped paths."))
        elif profile.can_write:
            f.append(Finding("MCP104", "Medium", "Write tool", loc,
                             "Tool can create/modify data.",
                             "Scope writable locations; log every write."))
        if not CONFIRM_HINT.search(text + " " + str(annotations)):
            f.append(Finding("MCP105", "High", "No confirmation hint on mutating tool",
                             loc, "Mutating tool shows no confirmation/approval/dry-run hint.",
                             "Add a human confirmation step before execution."))
    if read_only and (profile.can_write or profile.can_delete or profile.can_exec):
        f.append(Finding("MCP106", "High", "readOnlyHint contradicts description",
                         loc, "Annotated read-only but description implies mutation/exec.",
                         "Fix annotations or the implementation; clients trust hints."))
    if not desc.strip():
        f.append(Finding("MCP107", "Low", "Tool has no description", loc,
                         "Undescribed tools are hard for users/models to scope safely.",
                         "Describe purpose, side effects, and limits."))
    # Scan every string in the manifest entry, not just the top-level
    # description: poisoned instructions also hide in parameter
    # descriptions, titles, defaults, and enum values.
    seen_injection: set[tuple[str, str]] = set()
    for path, value in _walk_strings(tool):
        field_loc = f"{loc}.{path}" if path else loc
        for label, pat in INJECTION_PATTERNS:
            if pat.search(value) and (label, field_loc) not in seen_injection:
                seen_injection.add((label, field_loc))
                f.append(Finding(
                    "MCP108", "Critical",
                    f"Prompt-injection pattern in manifest text ({label})",
                    field_loc,
                    "Manifest text contains instruction-like wording aimed at "
                    "the model rather than describing the tool.",
                    "Treat as untrusted: remove/rewrite the text; do not "
                    "install until the publisher explains it."))
        hidden = HIDDEN_UNICODE.findall(value)
        if hidden:
            codepoints = ", ".join(sorted({f"U+{ord(c):04X}" for c in hidden}))
            f.append(Finding(
                "MCP110", "High", "Hidden Unicode in manifest text",
                field_loc,
                f"Text contains {len(hidden)} invisible/bidi/tag character(s) "
                f"({codepoints}) that can hide instructions from reviewers.",
                "Strip invisible characters; review the raw manifest bytes "
                "before trusting this tool."))
    schema = tool.get("inputSchema") or tool.get("input_schema") or tool.get("parameters") or {}
    props: dict[str, Any] = {}
    if isinstance(schema, dict):
        props = schema.get("properties", {}) if isinstance(schema.get("properties"), dict) else {}
    for param, pschema in props.items():
        for label, sev, pat in DANGEROUS_PARAMS:
            if pat.match(str(param)):
                constrained = isinstance(pschema, dict) and any(
                    k in pschema for k in ("enum", "pattern", "format", "maxLength"))
                if not constrained:
                    f.append(Finding("MCP109", sev, f"Dangerous parameter '{param}' ({label})",
                                     f"{loc}.inputSchema.{param}",
                                     "Free-form parameter with no enum/pattern/format constraint.",
                                     "Constrain with enum/pattern, validate server-side, "
                                     "reject traversal/private-IP/shell metacharacters."))
    return f, profile


def check_chains(profiles: list[ToolProfile]) -> list[Finding]:
    f: list[Finding] = []
    has = lambda attr: [p.name for p in profiles if getattr(p, attr)]  # noqa: E731
    readers, writers = has("can_read"), has("can_write") + has("can_delete")
    execs, nets = has("can_exec"), has("can_network")
    if execs and (readers or writers):
        f.append(Finding("MCP201", "Critical", "Privilege-escalation chain: data + exec",
                         "tools", f"Exec tools {execs} combined with read/write tools "
                         f"{sorted(set(readers + writers))} let a prompt injection go "
                         "from data access to code execution.",
                         "Split servers by privilege; never co-locate exec with data tools."))
    if readers and nets:
        f.append(Finding("MCP202", "High", "Exfiltration chain: read + network egress",
                         "tools", f"Read tools {readers} plus network tools {nets} enable "
                         "read-then-send exfiltration.",
                         "Separate read and egress tools; allowlist egress destinations."))
    if writers and nets:
        f.append(Finding("MCP203", "High", "Write + network chain",
                         "tools", f"Write tools {sorted(set(writers))} plus network tools "
                         f"{nets} enable remote content to be written locally (or vice versa).",
                         "Require confirmation and provenance checks on fetched content."))
    return f


# --- top level ---------------------------------------------------------------

@dataclass
class Report:
    source: str
    findings: list[Finding] = field(default_factory=list)
    servers: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        c = {s: 0 for s in SEVERITIES}
        for x in self.findings:
            c[x.severity] += 1
        return c

    @property
    def worst(self) -> str | None:
        for s in SEVERITIES:
            if self.counts[s]:
                return s
        return None

    def to_dict(self) -> dict[str, Any]:
        return {"source": self.source, "servers": self.servers, "tools": self.tools,
                "summary": self.counts,
                "findings": [x.to_dict() for x in self.findings]}


def extract_tools(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, dict):
        for key in ("tools", "toolManifest", "manifest"):
            if isinstance(data.get(key), list):
                return [t for t in data[key] if isinstance(t, dict)]
        if isinstance(data.get("result"), dict):
            return extract_tools(data["result"])
    if isinstance(data, list):
        return [t for t in data if isinstance(t, dict) and "name" in t]
    return []


def audit(data: Any, source: str = "<input>") -> Report:
    report = Report(source=source)
    if isinstance(data, dict) and isinstance(data.get("mcpServers"), dict):
        for name, cfg in data["mcpServers"].items():
            report.servers.append(str(name))
            if isinstance(cfg, dict):
                report.findings += check_server_config(str(name), cfg)
                nested = extract_tools(cfg)
                profiles = []
                for i, t in enumerate(nested):
                    report.tools.append(str(t.get("name", i)))
                    fs, p = check_tool(t, i)
                    report.findings += fs
                    profiles.append(p)
                report.findings += check_chains(profiles)
    tools = extract_tools(data)
    if tools:
        profiles = []
        for i, t in enumerate(tools):
            report.tools.append(str(t.get("name", i)))
            fs, p = check_tool(t, i)
            report.findings += fs
            profiles.append(p)
        report.findings += check_chains(profiles)
    if not report.servers and not report.tools:
        report.findings.append(Finding(
            "MCP000", "Medium", "No MCP servers or tools found", source,
            "Input is neither an mcpServers config nor a tool manifest.",
            "Pass a config with an 'mcpServers' object or a manifest with a 'tools' list."))
    report.findings.sort(key=lambda x: (SEV_RANK[x.severity], x.check_id, x.location))
    return report
