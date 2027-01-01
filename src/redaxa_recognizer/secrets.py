"""Local credential-shaped spans in logs and prompts. Never check a value with a provider."""

import re
from collections.abc import Iterator

from .entities import Entity

# Require an assignment, not a mention of a field in documentation or a prompt.
_FIELD = re.compile(
    r"""(?<![\w-])(?:
        (?P<API_KEY>(?:(?:x|openai|anthropic|azure_openai|google|gemini)[_-])?api[ _-]?key)
        |(?P<ACCESS_TOKEN>(?:(?:access|refresh|auth|id|bearer)[ _-]?)?token)
        |(?P<PASSWORD>(?:db[_-])?(?:password|passwd|pwd|wachtwoord))
        |(?P<SECRET>(?:(?:client|app|api)[ _-]?)?secret|aws_secret_access_key)
    )["']?[ \t]*[:=][ \t]*""",
    re.IGNORECASE | re.VERBOSE,
)
_VALUE = re.compile(
    r""""(?P<double>(?:[^"\\\r\n]|\\.)+)"|'(?P<single>(?:[^'\\\r\n]|\\.)+)'|"""
    r"""(?P<bare>[^\s"'`<>{}\[\](),;&|]+)"""
)
_AUTH = re.compile(
    r"""(?<![\w-])(?:bearer|authorization["']?[ \t]*[:=][ \t]*["']?basic)"""
    r"[ \t]+(?P<value>[a-z0-9._~+/=-]+)",
    re.IGNORECASE,
)
_SHAPE = re.compile(
    r"(?<![\w-])(?:"
    r"(?P<API_KEY>(?:sk-|sk_live_|sk_test_)[a-zA-Z0-9_-]{20,}|AIza[\w-]{35})"
    r"|(?P<ACCESS_TOKEN>(?:gh[pousr]_|github_pat_|hf_|xox[baprs]-)[a-zA-Z0-9_-]{20,}"
    r"|eyJ[\w-]{5,}\.eyJ[\w-]{5,}\.[\w-]{8,})"
    r")(?![\w-])",
    re.ASCII,
)
_PLACEHOLDER = re.compile(
    r"(?i)(?:your[-_ ].*|.*[-_ ]here|(?:api[-_]?)?key|password|wachtwoord|"
    r"(?:redacted|masked|placeholder|not_a_real)(?:[-_ ].*)?|hidden|undefined|not[-_ ]?set|omitted|"
    r"required|optional|missing|expired|invalid|unknown|vergeten|verlopen|"
    r"changeme|change[-_]me|example|default|true|false|null|none|"
    r"(?:access[-_]?)?token|(?:replace|insert|enter)[-_ ]?(?:password|token|key))"
)


def _plausible(label: str, value: str) -> bool:
    if len(value) < (6 if label == "PASSWORD" else 12) or len(set(value)) < 5:
        return False
    if value.startswith(("$", "{", "[", "<", "%", "os.getenv", "process.env.")):
        return False
    if _PLACEHOLDER.fullmatch(value):
        return False
    if not any(c.isalpha() for c in value):
        return False
    # Don't flag counters, short CamelCase field names or natural language messages.
    if any(c.isdigit() for c in value):
        return True
    if label == "PASSWORD":
        return any(not c.isalnum() and not c.isspace() for c in value)
    return len(value) >= 16 and not any(c.isspace() for c in value)


def _candidates(text: str) -> Iterator[tuple[str, int, str]]:
    cursor = 0
    for field in _FIELD.finditer(text):
        # Don't rescan the tail of a long unquoted assignment for every embedded '='.
        if field.start() < cursor:
            continue
        value = _VALUE.match(text, field.end())
        if value and value.lastgroup and field.lastgroup:
            cursor = value.end()
            group = value.lastgroup
            raw = value[group].rstrip(".") if group == "bare" else value[group]
            yield field.lastgroup, value.start(group), raw
    for auth in _AUTH.finditer(text):
        yield "ACCESS_TOKEN", auth.start("value"), auth["value"].rstrip(".")
    for token in _SHAPE.finditer(text):
        if token.lastgroup:
            yield token.lastgroup, token.start(), token[0]


class Secrets:
    def detect(self, text: str) -> Iterator[Entity]:
        seen = set()
        for label, start, raw in _candidates(text):
            end = start + len(raw)
            if (start, end) not in seen and _plausible(label, raw):
                seen.add((start, end))
                yield Entity(label=label, start=start, end=end, value=raw, source="regex")
