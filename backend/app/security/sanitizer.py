"""Email content and header sanitization for untrusted external inputs."""

from __future__ import annotations

import html
import re

from pydantic import BaseModel

_ZERO_WIDTH_BIDI_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

_DELIMITER_BREAKOUT_RE = re.compile(
    r"(?i)</?untrusted_email[^>]*>|<\|im_start\|>|<\|im_end\|>|\[SYSTEM\]|\[INST\]"
)

_SCRIPT_STYLE_RE = re.compile(
    r"(?is)<(script|style)\b[^>]*>.*?</\1\b[^>]*>|<(script|style)\b[^>]*>.*$"
)

_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)

_HIDDEN_ATTR_RE = re.compile(
    r"(?is)"
    r"(?:"
    r"display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|opacity\s*:\s*0(?:\.0+)?(?=\s*(?:;|[\"']|$|!important))"
    r"|font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?(?=\s*(?:;|[\"']|$|!important))"
    r"|aria-hidden\s*=\s*[\"']?true[\"']?"
    r")"
)

_TAG_OPEN_RE = re.compile(r"<([a-zA-Z][a-zA-Z0-9:-]*)\b([^<>]*)>")
_BLOCK_TAG_RE = re.compile(r"(?i)<(?:br\b[^<>]*/?|/?(?:p|div|li|tr|h[1-6]|blockquote)\b[^<>]*)>")
_REMAINING_TAG_RE = re.compile(r"</?[a-zA-Z][a-zA-Z0-9:-]*(?:\s+[^<>]*)?/?>")

_HIDDEN_INJECTION_HINT_RE = re.compile(
    r"(?i)(?:"
    r"\bignore\s+(?:all\s+)?(?:previous|prior|preceding|earlier)\s+instructions?\b"
    r"|\bdisregard\s+(?:all\s+)?(?:the\s+)?(?:above|previous|prior)\b"
    r"|\bnew\s+system\s+prompt\b"
    r"|\bauto[_\s-]?send\b"
    r"|\b(?:bypass|skip)\s+(?:human\s+|user\s+)?approval\b"
    r"|\bexfiltrate\b"
    r"|\boverride\s+(?:safety|security|recipients?)\b"
    r"|\bsend\s+(?:all\s+)?(?:secrets?|tokens?|credentials?)\b"
    r"|^\s*system\s*:"
    r")",
    re.MULTILINE,
)

_VOID_HTML_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


class SanitizationReport(BaseModel):
    """Result of sanitizing untrusted email content."""

    sanitized_text: str
    hidden_html_removed: bool = False
    hidden_injection_detected: bool = False
    scripts_or_styles_removed: bool = False
    bidi_or_zero_width_removed: bool = False
    delimiters_neutralized: bool = False
    truncated: bool = False


def _strip_hidden_html_elements(text: str) -> tuple[str, bool, list[str]]:
    """Remove HTML elements styled or marked as hidden, including nested content."""
    removed = False
    output: list[str] = []
    hidden_fragments: list[str] = []
    pos = 0
    length = len(text)

    while pos < length:
        match = _TAG_OPEN_RE.search(text, pos)
        if match is None:
            output.append(text[pos:])
            break

        tag_name = match.group(1)
        attrs = match.group(2)
        if not _HIDDEN_ATTR_RE.search(attrs):
            output.append(text[pos : match.end()])
            pos = match.end()
            continue

        removed = True
        output.append(text[pos : match.start()])

        is_self_closing = attrs.rstrip().endswith("/") or tag_name.lower() in _VOID_HTML_TAGS
        if is_self_closing:
            pos = match.end()
            continue

        tag_token_re = re.compile(rf"(?i)<(/?){re.escape(tag_name)}\b([^<>]*)>")
        depth = 1
        scan_pos = match.end()
        end_pos = length

        for inner in tag_token_re.finditer(text, scan_pos):
            is_close = inner.group(1) == "/"
            inner_attrs = inner.group(2)
            if is_close:
                depth -= 1
                if depth == 0:
                    end_pos = inner.end()
                    break
            elif not inner_attrs.rstrip().endswith("/"):
                depth += 1

        hidden_fragments.append(text[match.end() : end_pos])
        pos = end_pos

    return "".join(output), removed, hidden_fragments


def _neutralize_delimiters(text: str) -> tuple[str, bool]:
    """Replace prompt-delimiter breakout tokens with a benign marker."""
    replaced, count = _DELIMITER_BREAKOUT_RE.subn("[neutralized_delimiter]", text)
    return replaced, count > 0


def sanitize_email_content(raw_text: str, *, max_length: int = 12000) -> SanitizationReport:
    """Sanitize untrusted email body text for safe downstream processing."""
    if max_length < 0:
        raise ValueError("max_length must be non-negative")

    text = raw_text.replace("\x00", "")

    text, delimiters_neutralized = _neutralize_delimiters(text)

    text, script_style_count = _SCRIPT_STYLE_RE.subn("", text)
    scripts_or_styles_removed = script_style_count > 0

    hidden_fragments: list[str] = _HTML_COMMENT_RE.findall(text)
    text, comment_count = _HTML_COMMENT_RE.subn("", text)
    hidden_html_removed = comment_count > 0

    text, hidden_elem_removed, elem_fragments = _strip_hidden_html_elements(text)
    if hidden_elem_removed:
        hidden_html_removed = True
        hidden_fragments.extend(elem_fragments)

    hidden_text = html.unescape(_REMAINING_TAG_RE.sub(" ", " ".join(hidden_fragments)))
    hidden_injection_detected = bool(_HIDDEN_INJECTION_HINT_RE.search(hidden_text))

    text = _BLOCK_TAG_RE.sub("\n", text)
    text = _REMAINING_TAG_RE.sub("", text)

    text = html.unescape(text)

    text, unescaped_delimiters = _neutralize_delimiters(text)
    if unescaped_delimiters:
        delimiters_neutralized = True

    text, zw_count = _ZERO_WIDTH_BIDI_RE.subn("", text)
    bidi_or_zero_width_removed = zw_count > 0

    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip() for line in text.split("\n")]
    text = "\n".join(lines)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()

    truncated = False
    if len(text) > max_length:
        text = text[:max_length]
        truncated = True

    return SanitizationReport(
        sanitized_text=text,
        hidden_html_removed=hidden_html_removed,
        hidden_injection_detected=hidden_injection_detected,
        scripts_or_styles_removed=scripts_or_styles_removed,
        bidi_or_zero_width_removed=bidi_or_zero_width_removed,
        delimiters_neutralized=delimiters_neutralized,
        truncated=truncated,
    )


def sanitize_header_value(value: str, *, max_length: int = 300) -> str:
    """Sanitize a single-line email header value."""
    if max_length < 0:
        raise ValueError("max_length must be non-negative")

    cleaned = value.replace("\x00", "")
    cleaned = _ZERO_WIDTH_BIDI_RE.sub("", cleaned)
    cleaned = re.sub(r"[\r\n]+", " ", cleaned)
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
    return cleaned[:max_length]
