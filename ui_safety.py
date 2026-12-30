"""Display-safety helpers for the Streamlit UI (F-03).

Streamlit renders ``st.markdown`` as Markdown, which alone can load remote
images (a tracking beacon from a scraped title or model report), build links
from unescaped titles/URLs, and escape model-written values out of backtick
code spans. ``st.markdown(..., unsafe_allow_html=True)`` additionally hands
raw HTML to rehype-raw. Everything remote-derived therefore passes through
one of these helpers before it reaches a widget.
"""
import html
import re

from scrape import scrub_untrusted_text


def clean_text(value) -> str:
    """Remote text with control, zero-width and bidi characters removed."""
    if value is None:
        return ""
    return scrub_untrusted_text(str(value))


def html_escape(value) -> str:
    """Text for an ``unsafe_allow_html=True`` slot: no tag can survive."""
    return html.escape(clean_text(value), quote=True).replace("\n", " ").replace("\r", " ")


_MD_PUNCTUATION = re.compile(r"([\\`*_{}\[\]()#+\-.!|])")


def md_escape(value, max_chars=None) -> str:
    """One line of plain text that Markdown renders literally."""
    text = " ".join(clean_text(value).split())
    if max_chars is not None:
        text = text[:max_chars]
    escaped = _MD_PUNCTUATION.sub(r"\\\1", text)
    # Angle brackets become entities, not backslash escapes: even a renderer
    # that parses raw HTML in labels sees text, never a tag (F-03/Wave 2).
    return escaped.replace("<", "&lt;").replace(">", "&gt;")


def md_code_span(value, max_chars=500) -> str:
    """Content for a single-backtick code span: no backtick can close it."""
    text = " ".join(clean_text(value).split()).replace("`", "'")
    return text[:max_chars]


def safe_url(value, max_chars=500):
    """An http(s) URL safe to place in a Markdown link destination, or None."""
    url = clean_text(value).strip()
    if not url or len(url) > max_chars:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7f for ch in url):
        return None
    lowered = url.lower()
    if not (lowered.startswith("http://") or lowered.startswith("https://")):
        return None
    if any(ch in url for ch in '<>"\'`'):
        return None
    return url


def md_link(title, link) -> str:
    """A Markdown link whose text and destination cannot inject structure."""
    label = md_escape(title) or "Untitled"
    url = safe_url(link)
    if url is None:
        return label
    return "[{}](<{}>)".format(label, url)


_IMAGE_OPENER = re.compile(r"((?<!\\)(?:\\\\)*)!\[")
# Matched per line (no \s* crossing newlines, so blank lines stay linear).
_REFERENCE_LINE = re.compile(
    r"^([ \t]*(?:[-*+]|\d+[.)])?[ \t]*\[[^\]]+\]:[ \t]*)(<[^>\n]*>|\S+)")
_BACKSLASH_ESCAPE = re.compile(r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])")
_SAFE_DESTINATIONS = ("http://", "https://", "#", "mailto:", "tel:")
_UNSAFE_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*:")


def _destination_is_safe(destination: str) -> bool:
    """True when a Markdown link destination decodes to http(s)/anchor/mail."""
    dest = destination.strip()
    if dest.startswith("<") and dest.endswith(">"):
        dest = dest[1:-1]
    # Decode entities and backslash escapes, then drop whitespace/control so
    # `java&#115;cript:`, `javascript&colon;` and `javascript\:` collapse to
    # their real scheme before the check (differential-fuzzer finding).
    decoded = html.unescape(html.unescape(dest))
    decoded = _BACKSLASH_ESCAPE.sub(r"\1", decoded)
    decoded = re.sub(r"[\x00-\x20\x7f\u00a0\u2028\u2029]+", "", decoded).lower()
    if not decoded:
        return False
    if decoded.startswith(_SAFE_DESTINATIONS):
        return True
    # Relative paths are fine; a scheme-looking destination that is not in
    # the allow-list (javascript:, data:, file:, blob:, vbscript:) is not.
    if _UNSAFE_SCHEME.match(decoded):
        return False
    return decoded.startswith(("/", "./", "../", "?"))


def _sanitize_inline_links(text: str) -> str:
    """Replace every non-allow-listed `](destination)` with `](` + `#`."""
    out, pos, n = [], 0, len(text)
    while True:
        start = text.find("](", pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start + 2])
        k = start + 2
        while k < n and text[k] in " \t\n":
            k += 1
        if k < n and text[k] == "<":
            end = text.find(">", k + 1)
            if end != -1 and "\n" not in text[k:end]:
                dest = text[k:end + 1]
                rest = end + 1
            else:
                out.append(text[k:])
                break
        else:
            depth, rest = 0, k
            while rest < n:
                ch = text[rest]
                if ch == "\\":
                    rest += 2
                    continue
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    if depth == 0:
                        break
                    depth -= 1
                elif ch in " \t\n":
                    break
                rest += 1
            rest = min(rest, n)
            dest = text[k:rest]
        out.append(dest if _destination_is_safe(dest) else "#")
        pos = rest
    return "".join(out)


def _sanitize_reference_definitions(text: str) -> str:
    """Rewrite unsafe `[id]: destination` lines; one linear pass over lines."""
    out = []
    for line in text.splitlines(keepends=True):
        match = _REFERENCE_LINE.match(line)
        if match and not _destination_is_safe(match.group(2)):
            line = line[:match.start(2)] + "#" + line[match.end(2):]
        out.append(line)
    return "".join(out)


def sanitize_markdown(value) -> str:
    """Markdown written by a model from untrusted pages, made render-safe.

    Formatting (headings, lists, bold, code, links) is kept. Raw HTML is
    neutralised, Markdown images become ordinary links (no automatic remote
    fetch) and non-http(s)/anchor/mail link destinations (after entity and
    backslash decoding) collapse to ``#``. Idempotent on the formatting the
    presets ask for and on already-sanitised output.
    """
    text = clean_text(value)
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    # Escape an image opener when the run of backslashes before it is even
    # (0, 2, 4 ...): CommonMark renders `\\![x](url)` as literal "\" plus an
    # image. Adding one backslash makes the run odd and idempotent.
    text = _IMAGE_OPENER.sub(r"\1\\![", text)
    text = _sanitize_inline_links(text)
    text = _sanitize_reference_definitions(text)
    return text
