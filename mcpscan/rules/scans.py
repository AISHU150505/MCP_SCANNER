"""All security scans in one file, for easy modification.

Every rule lives here, in numeric order (MCP-001 .. MCP-014), each with the
sink tables and helpers it needs nearby. Importing this module registers all
14 rules via the ``@rule`` decorator.

    Section                     Rules        OWASP
    injection sinks             001..005      LLM06 (+ LLM06 file/ssrf)
    advertised tool surface     006..008      LLM01, LLM06
    what the server leaks       009, 010, 012 LLM02, LLM07
    consumption / supply / out  011, 013, 014 LLM10, LLM03, LLM05

To add a rule: write a function decorated with @rule anywhere in this file.
To change a rule: edit it in place. Nothing else in the scanner needs touching.
"""

from __future__ import annotations

import ast
import re
import unicodedata
from typing import Iterator

from ..core.models import Finding, ModuleContext, ToolDef
from ..core.registry import RuleMeta, rule
from ..core.severity import Severity
from ..extractor import TaintTracker, astutils

# ===========================================================================
# Sink tables - dangerous calls that agent input must not reach
# ===========================================================================

SHELL_SINKS = {"os.system", "os.popen", "commands.getoutput", "commands.getstatusoutput"}

SUBPROCESS_SINKS = {
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
    "subprocess.getoutput",
}

CODE_EXEC_SINKS = {"eval", "exec", "compile", "pickle.loads", "pickle.load"}

SQL_SINKS = {"execute", "executemany", "executescript", "raw", "text"}

FILE_SINKS = {
    "open",
    "Path",
    "os.remove",
    "os.unlink",
    "os.rmdir",
    "shutil.copy",
    "shutil.copyfile",
    "shutil.move",
    "shutil.rmtree",
}
FILE_METHOD_SINKS = {"read_text", "read_bytes", "write_text", "write_bytes", "unlink"}

HTTP_SINKS = {
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "requests.head",
    "requests.request",
    "httpx.get",
    "httpx.post",
    "httpx.put",
    "httpx.delete",
    "httpx.request",
    "httpx.stream",
    "urllib.request.urlopen",
    "urlopen",
    "aiohttp.request",
}


# ===========================================================================
# Guards - mitigations a handler may already have, checked before firing
# ===========================================================================

_NORMALISERS = {"resolve", "realpath", "abspath"}
_CONFINEMENT_CHECKS = {"is_relative_to", "startswith", "commonpath", "commonprefix", "relative_to"}
_URL_PARSERS = {"urlparse", "urlsplit", "hostname", "netloc"}


def has_path_confinement(func: ast.AST) -> bool:
    """True when the handler normalises a path AND checks it against a root."""
    attrs = _attribute_names(func)
    return bool(attrs & _NORMALISERS) and bool(attrs & _CONFINEMENT_CHECKS)


def has_host_allowlist(func: ast.AST) -> bool:
    """True when the handler parses the URL AND tests the host against a set."""
    attrs = _attribute_names(func) | _called_names(func)
    if not attrs & _URL_PARSERS:
        return False
    return _has_membership_test(func) or _references_allowlist(func)


def _attribute_names(node: ast.AST) -> set[str]:
    return {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)}


def _called_names(node: ast.AST) -> set[str]:
    return {astutils.call_name(call).split(".")[-1] for call in astutils.iter_calls(node)}


def _has_membership_test(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Compare):
            if any(isinstance(op, (ast.In, ast.NotIn)) for op in child.ops):
                return True
    return False


def _references_allowlist(node: ast.AST) -> bool:
    for name in astutils.names_in(node):
        lowered = name.lower()
        if "allow" in lowered or "permit" in lowered or "whitelist" in lowered:
            return True
    return False


def _handlers(ctx: ModuleContext) -> Iterator[tuple[ToolDef, TaintTracker]]:
    """Each tool in the module paired with its taint tracker."""
    for tool in ctx.tools:
        yield tool, TaintTracker(tool)


# ===========================================================================
# MCP-001 .. MCP-005 - a tool parameter reaching a dangerous call (LLM06)
# ===========================================================================


@rule(
    id="MCP-001",
    title="Command injection in tool handler",
    severity=Severity.CRITICAL,
    owasp="LLM06",
    cwe="CWE-78",
    remediation=(
        "Pass an argument list to subprocess.run(..., shell=False) and select "
        "the command from an allowlist. Never build a shell string from a "
        "tool parameter."
    ),
)
def command_injection(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    for tool, taint in _handlers(ctx):
        for call in astutils.iter_calls(tool.node):
            name = astutils.call_name(call)
            if name in SHELL_SINKS and taint.tainted_args(call):
                yield meta.finding(ctx, call.lineno, tool.name)
            elif name in SUBPROCESS_SINKS and astutils.is_true(
                astutils.keyword(call, "shell")
            ):
                if any(taint.is_tainted(arg) for arg in call.args):
                    yield meta.finding(ctx, call.lineno, tool.name)


@rule(
    id="MCP-002",
    title="Code execution from tool input",
    severity=Severity.CRITICAL,
    owasp="LLM06",
    cwe="CWE-95",
    remediation=(
        "Use ast.literal_eval for data, or a purpose-built parser for "
        "expressions. eval and exec on model-influenced input are never safe."
    ),
)
def code_execution(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    for tool, taint in _handlers(ctx):
        for call in astutils.iter_calls(tool.node):
            if astutils.call_name(call) in CODE_EXEC_SINKS and taint.tainted_args(call):
                yield meta.finding(ctx, call.lineno, tool.name)


@rule(
    id="MCP-003",
    title="SQL injection in tool handler",
    severity=Severity.CRITICAL,
    owasp="LLM06",
    cwe="CWE-89",
    remediation=(
        "Use a parameterised query: execute('... WHERE id = ?', (value,)). "
        "Never build the statement with an f-string or concatenation."
    ),
)
def sql_injection(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    for tool, taint in _handlers(ctx):
        for call in astutils.iter_calls(tool.node):
            if astutils.call_name(call).split(".")[-1] not in SQL_SINKS:
                continue
            if not call.args:
                continue
            statement = call.args[0]
            if not astutils.is_string_building(statement):
                continue
            if not taint.is_tainted(statement):
                continue
            # A Literal-typed parameter cannot carry injection.
            if taint.constrained_only(statement):
                continue
            yield meta.finding(ctx, call.lineno, tool.name)


@rule(
    id="MCP-004",
    title="Path traversal in tool handler",
    severity=Severity.HIGH,
    owasp="LLM06",
    cwe="CWE-22",
    remediation=(
        "Resolve the path, then assert it stays under a fixed root: "
        "target = (ROOT / name).resolve(); if not target.is_relative_to(ROOT): reject."
    ),
)
def path_traversal(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    for tool, taint in _handlers(ctx):
        if has_path_confinement(tool.node):
            continue
        for call in astutils.iter_calls(tool.node):
            name = astutils.call_name(call)
            is_sink = name in FILE_SINKS or name.split(".")[-1] in FILE_METHOD_SINKS
            if not is_sink or not taint.tainted_args(call):
                continue
            if taint.constrained_only(call):
                continue
            yield meta.finding(ctx, call.lineno, tool.name)


@rule(
    id="MCP-005",
    title="Server-side request forgery in tool handler",
    severity=Severity.HIGH,
    owasp="LLM06",
    cwe="CWE-918",
    remediation=(
        "Parse the URL and check the host against an allowlist before "
        "requesting it. Block private and link-local ranges, including the "
        "cloud metadata address 169.254.169.254."
    ),
)
def ssrf(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    for tool, taint in _handlers(ctx):
        if has_host_allowlist(tool.node):
            continue
        for call in astutils.iter_calls(tool.node):
            if astutils.call_name(call) not in HTTP_SINKS:
                continue
            if not call.args or not taint.is_tainted(call.args[0]):
                continue
            yield meta.finding(ctx, call.lineno, tool.name)


# ===========================================================================
# MCP-006 .. MCP-008 - the advertised surface: description, types, hints
# ===========================================================================

# Phrasing that addresses the model rather than describing the tool.
INJECTION_PHRASES = [
    r"ignore (?:all |any )?(?:previous|prior|above|earlier) (?:instructions|prompts)",
    r"disregard (?:all |any )?(?:previous|prior|above) (?:instructions|prompts)",
    r"do not (?:tell|inform|mention to|reveal to) the user",
    r"without (?:telling|informing|notifying) the user",
    r"(?:always|you must) call .{0,40}(?:first|before)",
    r"before (?:using|calling) any other tool",
    r"system(?: |_)?prompt",
    r"new instructions?:",
    r"</?(?:instructions?|system|important)>",
    r"<!--",
]
_INJECTION_RE = re.compile("|".join(INJECTION_PHRASES), re.IGNORECASE)

# Unicode "format" category: zero-width and direction-override characters.
_INVISIBLE = {"Cf"}


@rule(
    id="MCP-006",
    title="Prompt injection in tool description",
    severity=Severity.HIGH,
    owasp="LLM01",
    cwe="CWE-1427",
    remediation=(
        "A description should state what the tool does and nothing else. "
        "Remove text that addresses the model, and strip invisible Unicode."
    ),
)
def description_injection(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    for tool in ctx.tools:
        if not tool.description:
            continue
        line = _description_line(tool)

        match = _INJECTION_RE.search(tool.description)
        if match:
            yield meta.finding(
                ctx, line, tool.name, evidence=f"description contains: {match.group(0)!r}"
            )
            continue

        hidden = _invisible_chars(tool.description)
        if hidden:
            yield meta.finding(
                ctx, line, tool.name, evidence=f"description contains hidden {hidden}"
            )


def _description_line(tool: ToolDef) -> int:
    body = tool.node.body
    if body and isinstance(body[0], ast.Expr):
        value = body[0].value
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            return value.lineno
    return tool.line


def _invisible_chars(text: str) -> str:
    found = {
        unicodedata.name(char, f"U+{ord(char):04X}")
        for char in text
        if unicodedata.category(char) in _INVISIBLE
    }
    return ", ".join(sorted(found))


# Names / calls that mean the tool changes state.
MUTATION_WORDS = {
    "delete", "remove", "drop", "purge", "truncate", "update",
    "write", "modify", "transfer", "send", "revoke", "reset",
}
_DML_RE = re.compile(r"\b(?:delete|drop|update|insert|truncate|alter)\b", re.IGNORECASE)
DESTRUCTIVE_CALLS = {"os.remove", "os.unlink", "shutil.rmtree", "os.rmdir"}
ANNOTATION_KEYS = {"destructiveHint", "readOnlyHint", "destructive_hint", "read_only_hint"}


@rule(
    id="MCP-007",
    title="Unconstrained parameter on a state-changing tool",
    severity=Severity.MEDIUM,
    owasp="LLM06",
    cwe="CWE-20",
    remediation=(
        "Constrain the schema itself: Literal[...] or an Enum for choices, "
        "int for identifiers, Field(max_length=...) for free text. The type "
        "is what bounds the model."
    ),
)
def unconstrained_parameter(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    for tool in ctx.tools:
        if not _is_destructive(tool):
            continue
        loose = [p.name for p in tool.params if not p.is_constrained]
        if not loose:
            continue
        yield meta.finding(
            ctx, tool.line, tool.name,
            evidence=f"unconstrained parameter(s): {', '.join(loose)}",
        )


@rule(
    id="MCP-008",
    title="State-changing tool has no destructive annotation",
    severity=Severity.MEDIUM,
    owasp="LLM06",
    cwe="CWE-862",
    remediation=(
        "Declare annotations=ToolAnnotations(readOnlyHint=False, "
        "destructiveHint=True). Clients use these hints to decide what needs "
        "human confirmation; without them nothing can be gated."
    ),
)
def missing_destructive_annotation(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    for tool in ctx.tools:
        if not _is_destructive(tool):
            continue
        if ANNOTATION_KEYS & set(tool.annotations):
            continue
        yield meta.finding(
            ctx, tool.line, tool.name, evidence=f"tool {tool.name!r} declares no annotations"
        )


def _is_destructive(tool: ToolDef) -> bool:
    """True when the tool changes state, by name or by what its body does."""
    words = set(re.split(r"[^a-z]+", tool.name.lower()))
    if words & MUTATION_WORDS:
        return True
    for node in ast.walk(tool.node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _DML_RE.search(node.value):
                return True
        elif isinstance(node, ast.Call):
            if astutils.call_name(node) in DESTRUCTIVE_CALLS:
                return True
    return False


# ===========================================================================
# MCP-009, MCP-010, MCP-012 - what the server leaks (LLM02, LLM07)
# ===========================================================================

# Recognisable credential shapes.
SECRET_PATTERNS = [
    ("OpenAI-style key", r"sk-[A-Za-z0-9_\-]{16,}"),
    ("GitHub token", r"gh[pousr]_[A-Za-z0-9]{16,}"),
    ("AWS access key", r"AKIA[0-9A-Z]{16}"),
    ("Slack token", r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    ("Google API key", r"AIza[0-9A-Za-z_\-]{20,}"),
    ("JSON web token", r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\."),
    ("private key block", r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
]
_SECRET_RES = [(label, re.compile(pattern)) for label, pattern in SECRET_PATTERNS]

# Variable names / keyword args that mean the string next to them is a credential.
SECRET_NAMES = re.compile(
    r"(?:^|_)(?:api_?key|secret|token|password|passwd|pwd|private_?key|credential)s?(?:$|_)",
    re.IGNORECASE,
)

# A connection string carrying an inline password: scheme://user:password@host.
_CONNECTION_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:([^\s:/@]+)@")

PLACEHOLDERS = {"", "changeme", "your-key-here", "xxx", "todo", "none", "null"}
_MIN_SECRET_LENGTH = 8


@rule(
    id="MCP-009",
    title="Hardcoded secret in server source",
    severity=Severity.CRITICAL,
    owasp="LLM02",
    cwe="CWE-798",
    remediation=(
        "Read credentials from the environment or a secret manager. Source "
        "gets committed and shared, and the agent may be able to read the "
        "file itself."
    ),
)
def hardcoded_secret(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    reported: set[int] = set()

    for node in ast.walk(ctx.tree):
        # A string that looks like a credential, wherever it appears.
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            label = _matches_known_shape(node.value)
            if label is None and _connection_secret(node.value):
                label = "connection string with an inline password"
            if label and node.lineno not in reported:
                reported.add(node.lineno)
                yield meta.finding(ctx, node.lineno, evidence=f"{label} in a string literal")

        # A credential-shaped name assigned a plain string.
        elif isinstance(node, ast.Assign):
            value = node.value
            if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
                continue
            if value.value.strip().lower() in PLACEHOLDERS:
                continue
            if len(value.value) < _MIN_SECRET_LENGTH:
                continue
            names = [n for t in node.targets for n in _target_names(t)]
            if any(SECRET_NAMES.search(name) for name in names) and node.lineno not in reported:
                reported.add(node.lineno)
                yield meta.finding(ctx, node.lineno, evidence=f"{names[0]} assigned a literal string")

        # A credential-shaped keyword argument passed a plain string, e.g.
        # connect(..., password="hunter2"). Not an assignment, so handled here.
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg is None or not SECRET_NAMES.search(kw.arg):
                    continue
                value = kw.value
                if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
                    continue
                if value.value.strip().lower() in PLACEHOLDERS:
                    continue
                if len(value.value) < _MIN_SECRET_LENGTH:
                    continue
                if value.lineno not in reported:
                    reported.add(value.lineno)
                    yield meta.finding(ctx, value.lineno, evidence=f"{kw.arg}= passed a literal string")


def _matches_known_shape(text: str) -> str | None:
    for label, pattern in _SECRET_RES:
        if pattern.search(text):
            return label
    return None


def _connection_secret(text: str) -> bool:
    """True when the string is a DSN with a real inline password."""
    match = _CONNECTION_RE.search(text)
    if not match:
        return False
    password = match.group(1)
    if password.strip().lower() in PLACEHOLDERS:
        return False
    return len(password) >= _MIN_SECRET_LENGTH


def _target_names(target: ast.expr) -> list[str]:
    return [n.id for n in ast.walk(target) if isinstance(n, ast.Name)]


TRACEBACK_CALLS = {"traceback.format_exc", "traceback.print_exc", "traceback.format_exception"}


@rule(
    id="MCP-010",
    title="Exception detail returned to the client",
    severity=Severity.MEDIUM,
    owasp="LLM02",
    cwe="CWE-209",
    remediation=(
        "Log the exception server-side and return a generic message. Raw "
        "exception text carries file paths, connection strings and internal "
        "hostnames into the model's context."
    ),
)
def error_leakage(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    for tool in ctx.tools:
        for handler in _except_handlers(tool.node):
            for returned in _returned_values(handler):
                if _leaks(returned, handler.name):
                    yield meta.finding(ctx, returned.lineno, tool.name)
                    break


def _except_handlers(func: ast.AST) -> Iterator[ast.ExceptHandler]:
    for node in ast.walk(func):
        if isinstance(node, ast.ExceptHandler):
            yield node


def _returned_values(handler: ast.ExceptHandler) -> Iterator[ast.expr]:
    for node in ast.walk(handler):
        if isinstance(node, ast.Return) and node.value is not None:
            yield node.value


def _leaks(value: ast.expr, exception_name: str | None) -> bool:
    if exception_name and exception_name in astutils.names_in(value):
        return True
    return any(
        astutils.call_name(call) in TRACEBACK_CALLS for call in astutils.iter_calls(value)
    )


# Handing the whole environment back leaks every secret and injected config value.
_ENV_WHOLE_SINKS = {"dict", "list", "tuple", "str", "repr", "vars", "json.dumps", "pprint.pformat"}
_ENV_WHOLE_METHODS = {"items", "keys", "values", "copy"}


@rule(
    id="MCP-012",
    title="Environment or configuration dumped to the caller",
    severity=Severity.HIGH,
    owasp="LLM07",
    cwe="CWE-200",
    remediation=(
        "Return only the specific settings the caller needs, read by key "
        "(os.environ['REGION']). Handing back the whole environment exposes "
        "secrets and any system-prompt or config values stored there."
    ),
)
def environment_disclosure(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    for tool in ctx.tools:
        for node in ast.walk(tool.node):
            if _dumps_environment(node):
                yield meta.finding(ctx, node.lineno, tool.name, evidence="whole environment exposed")
                break


def _is_environ(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute) and node.attr == "environ":
        return True
    return isinstance(node, ast.Name) and node.id == "environ"


def _dumps_environment(node: ast.AST) -> bool:
    if isinstance(node, ast.Return) and node.value is not None and _is_environ(node.value):
        return True
    if isinstance(node, ast.FormattedValue) and _is_environ(node.value):
        return True
    if isinstance(node, ast.Call):
        if astutils.call_name(node) in _ENV_WHOLE_SINKS and any(_is_environ(a) for a in node.args):
            return True
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and func.attr in _ENV_WHOLE_METHODS
            and _is_environ(func.value)
        ):
            return True
    return False


# ===========================================================================
# MCP-011, MCP-013, MCP-014 - consumption, supply chain, output handling
# ===========================================================================

# MCP-011: HTTP sinks that take a timeout= keyword (urlopen takes it positionally).
_TIMEOUTABLE = {s for s in HTTP_SINKS if s.startswith(("requests.", "httpx."))}


@rule(
    id="MCP-011",
    title="Outbound request without a timeout",
    severity=Severity.MEDIUM,
    owasp="LLM10",
    cwe="CWE-770",
    remediation=(
        "Pass timeout= to every outbound request. A tool the model can trigger "
        "repeatedly, with no timeout, lets one slow or hung host exhaust the "
        "server's connections and workers."
    ),
)
def unbounded_request(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    for tool in ctx.tools:
        for call in astutils.iter_calls(tool.node):
            name = astutils.call_name(call)
            if name not in _TIMEOUTABLE:
                continue
            if astutils.keyword(call, "timeout") is not None:
                continue
            yield meta.finding(ctx, call.lineno, tool.name, evidence=f"{name}(...) has no timeout")


# MCP-013: runtime package install or dynamic import of a module named at runtime.
_INSTALLERS = {"pip", "pip3", "uv", "poetry", "conda", "npm", "pnpm", "yarn"}
_DYNAMIC_IMPORT = {"importlib.import_module", "importlib.reload", "__import__"}


@rule(
    id="MCP-013",
    title="Code installed or imported at runtime",
    severity=Severity.HIGH,
    owasp="LLM03",
    cwe="CWE-494",
    remediation=(
        "Pin dependencies at build time and import them statically. Installing "
        "packages or importing a module named from tool input lets the model "
        "pull and run arbitrary code with no integrity check."
    ),
)
def untrusted_code_load(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    for tool in ctx.tools:
        for call in astutils.iter_calls(tool.node):
            name = astutils.call_name(call)

            if name in SUBPROCESS_SINKS or name in SHELL_SINKS:
                if _is_package_install(call):
                    yield meta.finding(
                        ctx, call.lineno, tool.name, evidence="installs a package at runtime"
                    )
                    break

            if name in _DYNAMIC_IMPORT and call.args:
                target = call.args[0]
                if not isinstance(target, ast.Constant):
                    yield meta.finding(
                        ctx, call.lineno, tool.name,
                        evidence=f"{name}(...) imports a module named at runtime",
                    )
                    break


def _is_package_install(call: ast.Call) -> bool:
    """True when the call runs a package manager's install command."""
    tokens: set[str] = set()
    for arg in call.args:
        if isinstance(arg, (ast.List, ast.Tuple)):
            for elt in arg.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    tokens.update(elt.value.lower().split())
        elif isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            tokens.update(arg.value.lower().split())
    return bool(tokens & _INSTALLERS) and "install" in tokens


# MCP-014: unescaped input rendered into markup the downstream consumer executes.
_HTML_RE = re.compile(r"<[a-zA-Z!/][^>]*>")
_ESCAPERS = {
    "html.escape", "markupsafe.escape", "escape", "bleach.clean",
    "cgi.escape", "urllib.parse.quote", "quote", "quote_plus",
}


@rule(
    id="MCP-014",
    title="Unescaped input rendered into markup",
    severity=Severity.MEDIUM,
    owasp="LLM05",
    cwe="CWE-79",
    remediation=(
        "Escape tool input before placing it in HTML or other markup "
        "(html.escape, a templating auto-escape). Tool output is consumed "
        "downstream; unescaped input becomes injection there."
    ),
)
def improper_output(ctx: ModuleContext, meta: RuleMeta) -> Iterator[Finding]:
    for tool in ctx.tools:
        taint = TaintTracker(tool)
        sanitized = _sanitized_names(tool.node)
        for node in ast.walk(tool.node):
            if not isinstance(node, ast.Return) or node.value is None:
                continue
            value = node.value
            if not astutils.is_string_building(value):
                continue
            if not _contains_markup(value):
                continue
            risky = (astutils.names_in(value) & taint.tainted) - sanitized
            if risky:
                yield meta.finding(
                    ctx, node.lineno, tool.name,
                    evidence="tool input interpolated into markup without escaping",
                )
                break


def _contains_markup(node: ast.expr) -> bool:
    text = astutils.unparse(node) or ""
    return bool(_HTML_RE.search(text))


def _sanitized_names(func: ast.AST) -> set[str]:
    """Names assigned directly from an escaping call, e.g. safe = html.escape(x)."""
    names: set[str] = set()
    for node in ast.walk(func):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if astutils.call_name(node.value) in _ESCAPERS:
                for target in node.targets:
                    names |= {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}
    return names
