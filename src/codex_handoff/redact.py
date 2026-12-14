"""Deterministic secret redaction, untrusted metadata sanitization, and UTF-8 safe slicing."""

from __future__ import annotations

import re

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

REDACTED = "[REDACTED]"

_ANSI_ESCAPE_RE = re.compile(
    r"(?:\x1b|\x9b)\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-_]"
)
_INVISIBLE_AND_BIDI_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\U000e0000-\U000e007f\U000e0100-\U000e01ef]+"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_MULTILINE_DANGEROUS_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]+")

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r"(?:(?!-----BEGIN [A-Z0-9 ]*PRIVATE KEY)[\s\S])*?"
    r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
)
_UNCLOSED_PEM_RE = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)(?! \[REDACTED\])"
    r"(?:\r?\n(?!-----)(?:[ \t]*(?=\r?\n|$)|[A-Za-z0-9+/=_:.-][^\r\n]*))+"
)
_URL_USER_PASS_RE = re.compile(r"(://[^/?#@\s:\[\]]*:)((?!\[REDACTED\]@)[^/?#@\s\[\]]+)(@)")
_URL_SINGLE_TOKEN_RE = re.compile(r"(?<![Ss][Ss][Hh])(://)(?!\[REDACTED\]@)([^/?#@\s:\[\]]+)(@)")
_QUOTED_HEADER_SECRET_RE = re.compile(
    r"(?im)(?P<hq>[\"'])(?P<hname>(?:Set-)?Cookie|(?:Proxy-)?Authorization)\s*:\s*"
    r"(?P<hscheme>(?:(?:Bearer|Basic|Digest|Token|AWS4-HMAC-SHA256)\s+)?)"
    r"(?!\[REDACTED\])(?:\\.|(?!(?P=hq)|[\r\n]).)+(?P<hclose>(?P=hq))?"
)
_AUTH_HEADER_RE = re.compile(
    r"(?im)(?<![\"'\w-])((?:Proxy-)?Authorization\s*:\s*(?:(?:Bearer|Basic|Digest|Token|AWS4-HMAC-SHA256)\s+)?)(?!\[REDACTED\])([^\r\n]+)"
)
_CLI_SECRET_FLAG_RE = re.compile(
    r"(?i)(--(?:[A-Za-z0-9_-]*-)?(?:bearer|token|api[-_]?key|secret|password|passwd|client[-_]?secret|access[-_]?key|private[-_]?key)(?:\s+|=))"
    r"(?!\[REDACTED\])"
    r"(?:(?P<fq>[\"'])(?:\\.|(?!(?P=fq)).)*(?P=fq)|(?P<ufq>[\"'])(?:\\.|(?!(?P=ufq)|[\r\n]).)+|[^\s'\";)\]}]+)"
)
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b((?:Bearer|Basic|Token)\s+)(?!\[REDACTED\])([A-Za-z0-9._\-~+/]+={0,2})(?![A-Za-z0-9._\-~+/=:\[])"
)
_PLAIN_PROSE_AFTER_SCHEME = {
    "bearer": frozenset(
        {
            "token",
            "tokens",
            "auth",
            "authentication",
            "authorization",
            "scheme",
            "header",
            "headers",
            "credential",
            "credentials",
            "format",
            "flow",
        }
    ),
    "basic": frozenset(
        {
            "auth",
            "authentication",
            "authorization",
            "test",
            "tests",
            "check",
            "checks",
            "config",
            "configuration",
            "setup",
            "support",
            "mode",
            "flow",
            "usage",
            "validation",
            "error",
            "errors",
            "handler",
            "feature",
            "features",
            "info",
        }
    ),
    "token": frozenset(
        {
            "refresh",
            "auth",
            "authentication",
            "authorization",
            "validation",
            "limit",
            "limits",
            "count",
            "counts",
            "counter",
            "bucket",
            "expired",
            "expiry",
            "expiration",
            "rotation",
            "exchange",
            "endpoint",
            "parser",
            "parsing",
            "format",
            "type",
            "types",
            "scope",
            "scopes",
            "cache",
            "store",
            "storage",
            "leak",
            "redaction",
            "error",
            "errors",
            "header",
            "headers",
            "based",
            "flow",
        }
    ),
}
_COOKIE_HEADER_RE = re.compile(
    r"(?im)(?<![\"'\w-])((?:Set-)?Cookie\s*:\s*)(?!\[REDACTED\])([^\r\n]+)"
)
_COOKIE_ENV_RE = re.compile(r"(?im)\b([A-Z0-9_]*COOKIE\s*=\s*['\"]?)(?!\[REDACTED\])([^\r\n'\"]+)")
_JSON_SECRET_KV_RE = re.compile(
    r"(?i)(?P<prefix>(?P<q1>[\"'])(?:[A-Za-z0-9_.-]*?(?:api[_-]?key|secret|token|password|passwd|cookie|authorization|client[_-]?secret|access[_-]?key|private[_-]?key))(?P=q1)\s*:\s*(?P<q2>[\"']))"
    r"(?:\\.|(?!(?P=q2)).)*"
    r"(?P<suffix>(?P=q2))"
)
_UNCLOSED_JSON_SECRET_KV_RE = re.compile(
    r"(?i)(?P<prefix>(?P<q1>[\"'])(?:[A-Za-z0-9_.-]*?(?:api[_-]?key|secret|token|password|passwd|cookie|authorization|client[_-]?secret|access[_-]?key|private[_-]?key))(?P=q1)\s*:\s*(?P<q2>[\"']))"
    r"(?!\[REDACTED\])"
    r"(?:\\.|(?!(?P=q2)|[\r\n]).)+"
)
_QUOTED_KV_SECRET_RE = re.compile(
    r"(?i)\b(?P<kprefix>(?:[A-Z0-9_]*?(?:api[_-]?key|secret|token|password|passwd|cookie|authorization|client[_-]?secret|access[_-]?key|private[_-]?key))\s*[=:]\s*(?P<vq>[\"']))"
    r"(?:\\.|(?!(?P=vq)).)*"
    r"(?P<vsuffix>(?P=vq))"
)
_UNCLOSED_QUOTED_KV_SECRET_RE = re.compile(
    r"(?i)\b(?P<kprefix>(?:[A-Z0-9_]*?(?:api[_-]?key|secret|token|password|passwd|cookie|authorization|client[_-]?secret|access[_-]?key|private[_-]?key))\s*[=:]\s*(?P<vq>[\"']))"
    r"(?!\[REDACTED\])"
    r"(?:\\.|(?!(?P=vq)|[\r\n]).)+"
)
_KNOWN_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:"
    r"sk-[A-Za-z0-9_-]{16,}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,}"
    r")\b"
)
_KV_EQUALS_SECRET_RE = re.compile(
    r"(?i)\b((?:[A-Z0-9_]*?(?:api[_-]?key|secret|token|password|passwd|authorization|cookie|client[_-]?secret|access[_-]?key|private[_-]?key))"
    r"\s*=\s*)(?!\[REDACTED\])([^\s'\";)\]}]+)"
)
_KV_COLON_SECRET_RE = re.compile(
    r"(?i)\b((?:[A-Z0-9_]*?(?:api[_-]?key|secret|token|password|passwd|client[_-]?secret|access[_-]?key|private[_-]?key))"
    r"\s*:\s*)(?!\[REDACTED\])([^\s'\";)\]}]+)"
)

_STRUCTURED_SECRET_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|client[_-]?secret|private[_-]?key|access[_-]?key|password|passwd|authorization|set[_-]?cookie|^cookie$|^secret$|^token$|auth[_-]?token|access[_-]?token|refresh[_-]?token)"
)
_SAFE_SCHEMA_KEYS = frozenset(
    {
        "handoff_id",
        "workspace_id",
        "status",
        "created_at",
        "updated_at",
        "leased_at",
        "consumed_at",
        "leased_by_session",
        "consumed_by_session",
        "cloned_from_backup_id",
        "orphan_reason",
        "source_session_id",
        "session_id_source",
        "is_git_repo",
        "head_commit",
        "sequencer_state",
        "worktree_fingerprint",
        "state",
        "last_single_turn_tokens",
        "resume_token",
    }
)


def _replace_cli_secret_flag(match: re.Match[str]) -> str:
    prefix = match.group(1)
    q = match.group("fq")
    if q:
        return f"{prefix}{q}{REDACTED}{q}"
    uq = match.group("ufq")
    if uq:
        return f"{prefix}{uq}{REDACTED}"
    return f"{prefix}{REDACTED}"


def _replace_auth_scheme(match: re.Match[str]) -> str:
    prefix = match.group(1)
    value = match.group(2)
    start = match.start()
    if start > 0 and match.string[start - 1] == "-":
        return f"{prefix}{REDACTED}"
    scheme_low = prefix.strip().lower()
    allowed_prose = _PLAIN_PROSE_AFTER_SCHEME.get(scheme_low)
    if (
        allowed_prose is not None
        and value.isascii()
        and value.isalpha()
        and value.islower()
        and value in allowed_prose
    ):
        return match.group(0)
    return f"{prefix}{REDACTED}"


def _replace_quoted_header_secret(match: re.Match[str]) -> str:
    hq = match.group("hq")
    hname = match.group("hname")
    hscheme = match.group("hscheme") or ""
    hclose = match.group("hclose") or ""
    return f"{hq}{hname}: {hscheme}{REDACTED}{hclose}"


def redact_secrets(text: str) -> str:
    if not text:
        return ""
    out = text
    if "\x1b" in out or "\x9b" in out:
        out = _ANSI_ESCAPE_RE.sub("", out)
    if not out.isascii():
        out = _INVISIBLE_AND_BIDI_RE.sub("", out)
    if "PRIVATE KEY" in out:
        out = _PEM_BLOCK_RE.sub(
            f"-----BEGIN PRIVATE KEY----- {REDACTED} -----END PRIVATE KEY-----",
            out,
        )
        out = _UNCLOSED_PEM_RE.sub(rf"\1 {REDACTED}", out)
    out = _URL_USER_PASS_RE.sub(rf"\1{REDACTED}\3", out)
    out = _URL_SINGLE_TOKEN_RE.sub(rf"\1{REDACTED}\3", out)
    out = _JSON_SECRET_KV_RE.sub(rf"\g<prefix>{REDACTED}\g<suffix>", out)
    out = _UNCLOSED_JSON_SECRET_KV_RE.sub(rf"\g<prefix>{REDACTED}", out)
    out = _QUOTED_HEADER_SECRET_RE.sub(_replace_quoted_header_secret, out)
    out = _COOKIE_HEADER_RE.sub(rf"\1{REDACTED}", out)
    out = _AUTH_HEADER_RE.sub(rf"\1{REDACTED}", out)
    out = _QUOTED_KV_SECRET_RE.sub(rf"\g<kprefix>{REDACTED}\g<vsuffix>", out)
    out = _UNCLOSED_QUOTED_KV_SECRET_RE.sub(rf"\g<kprefix>{REDACTED}", out)
    out = _CLI_SECRET_FLAG_RE.sub(_replace_cli_secret_flag, out)
    out = _COOKIE_ENV_RE.sub(rf"\1{REDACTED}", out)
    out = _KNOWN_TOKEN_PREFIX_RE.sub(REDACTED, out)
    out = _KV_EQUALS_SECRET_RE.sub(rf"\1{REDACTED}", out)
    out = _KV_COLON_SECRET_RE.sub(rf"\1{REDACTED}", out)
    out = _AUTH_SCHEME_RE.sub(_replace_auth_scheme, out)
    return out


def redact_structure(value: Any, *, key_name: str | None = None) -> Any:
    """Recursively scrub secrets from structured dictionaries/lists prior to persistence or output."""
    if key_name and key_name in _SAFE_SCHEMA_KEYS:
        return value
    if key_name and _STRUCTURED_SECRET_KEY_RE.search(key_name):
        if value is None:
            return None
        return REDACTED
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [redact_structure(item) for item in value]
    if isinstance(value, tuple):
        return [redact_structure(item) for item in value]
    if isinstance(value, dict) or hasattr(value, "items"):
        scrubbed: dict[str, Any] = {}
        for k, v in value.items():
            ks = redact_secrets(str(k)) if isinstance(k, str) and k not in _SAFE_SCHEMA_KEYS else str(k)
            scrubbed[ks] = redact_structure(v, key_name=str(k))
        return scrubbed
    return value


def sanitize_cognition_text(value: str, *, allow_newlines: bool = False) -> str:
    if not value:
        return ""
    cleaned = _ANSI_ESCAPE_RE.sub("", value)
    cleaned = _INVISIBLE_AND_BIDI_RE.sub("", cleaned)
    if allow_newlines:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
        cleaned = _MULTILINE_DANGEROUS_CTRL_RE.sub(" ", cleaned)
        return cleaned.strip()
    cleaned = _CONTROL_CHARS_RE.sub(" ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def sanitize_untrusted_meta(
    value: str,
    *,
    max_chars: int = 240,
    strip_backticks: bool = False,
) -> str:
    if not value:
        return ""
    cleaned = _ANSI_ESCAPE_RE.sub("", value)
    cleaned = _INVISIBLE_AND_BIDI_RE.sub("", cleaned)
    cleaned = _CONTROL_CHARS_RE.sub(" ", cleaned)
    if strip_backticks:
        cleaned = cleaned.replace("`", "'")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if max_chars > 0 and len(cleaned) > max_chars:
        if max_chars <= 3:
            return cleaned[:max_chars]
        return cleaned[: max_chars - 3] + "..."
    return cleaned


def truncate_utf8_bytes(
    text: str,
    max_bytes: int,
    suffix: str = "\n... [truncated]",
) -> str:
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    suffix_bytes = suffix.encode("utf-8")
    if len(suffix_bytes) >= max_bytes:
        return raw[:max_bytes].decode("utf-8", errors="ignore")
    budget = max_bytes - len(suffix_bytes)
    prefix = raw[:budget].decode("utf-8", errors="ignore")
    return prefix + suffix
