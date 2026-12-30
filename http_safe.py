"""Bounded, validated JSON fetches for provider catalogue/probe calls (F-08).

Provider base URLs come from the environment and, for the custom provider,
from whoever is using the UI. requests.get follows redirects, trusts env
proxies, and reads the whole body into memory, so a hostile or mistyped
endpoint could make Robin request an internal address or allocate an
unbounded response. This helper validates the URL (and every same-origin
hop), refuses link-local/metadata targets, streams with a hard byte cap and
parses JSON from the capped bytes.
"""
import ipaddress
import json
import socket
import threading
from urllib.parse import urljoin, urlsplit

import requests

MAX_PROVIDER_URL_CHARS = 2048
MAX_PROVIDER_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_PROVIDER_REDIRECTS = 3
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
_BLOCKED_HOSTNAMES = frozenset({
    "metadata.google.internal", "metadata", "instance-data", "169.254.169.254",
    "fd00:ec2::254",
})
_METADATA_V6 = ipaddress.IPv6Address("fd00:ec2::254")
_RESERVED_SUFFIXES = (".example", ".test", ".invalid", ".localhost")
_session_local = threading.local()


class ProviderUrlError(ValueError):
    """A provider URL or response Robin will not fetch."""


def _http_get(url, headers=None, timeout=None):
    """One direct GET through a session that ignores proxy/CA/netrc env (F-24)."""
    session = getattr(_session_local, "session", None)
    if session is None:
        session = requests.Session()
        session.trust_env = False
        _session_local.session = session
    return session.get(url, headers=headers or {}, timeout=timeout,
                       stream=True, allow_redirects=False)


def _numeric_ipv4(host):
    """Parse inet_aton-style numeric IPv4 forms (decimal/hex/octal, 1-4 parts)."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values = []
    for part in parts:
        if not part:
            return None
        try:
            if part.lower().startswith("0x"):
                values.append(int(part, 16))
            elif len(part) > 1 and part.startswith("0"):
                values.append(int(part, 8))
            else:
                values.append(int(part, 10))
        except ValueError:
            return None
    if len(values) == 1:
        if values[0] > 0xFFFFFFFF:
            return None
        return ipaddress.IPv4Address(values[0])
    if any(v > 255 for v in values[:-1]) or values[-1] > (1 << (8 * (5 - len(values)))) - 1:
        return None
    if len(values) == 2:
        return ipaddress.IPv4Address((values[0] << 24) | values[1])
    if len(values) == 3:
        return ipaddress.IPv4Address((values[0] << 24) | (values[1] << 16) | values[2])
    return ipaddress.IPv4Address(".".join(str(v) for v in values))


def _addresses_for_host(host):
    """IPs a host names: literals/numeric forms directly, DNS names resolved."""
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    numeric = _numeric_ipv4(host)
    if numeric is not None:
        return [numeric]
    if host == "localhost" or host.endswith(_RESERVED_SUFFIXES):
        return []
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    seen = []
    for info in infos:
        raw = str(info[4][0]).split("%", 1)[0]
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if address not in seen:
            seen.append(address)
    return seen


def _blocked_address(address):
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_loopback:  # local providers (Ollama/LM Studio) are supported
        return False
    return (address.is_link_local or address.is_unspecified
            or address.is_multicast or address.is_reserved
            or address == _METADATA_V6)


def validate_provider_url(url, allow_link_local=False):
    """Return `url` if it is an unambiguous http(s) URL Robin may fetch."""
    raw = url if isinstance(url, str) else ""
    if not raw or len(raw) > MAX_PROVIDER_URL_CHARS:
        raise ProviderUrlError("provider URL is empty or longer than %d characters"
                               % MAX_PROVIDER_URL_CHARS)
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7f for ch in raw):
        raise ProviderUrlError("provider URL contains whitespace or control characters")
    if "\\" in raw:
        raise ProviderUrlError("provider URL contains a backslash")
    try:
        parts = urlsplit(raw)
        parts.port  # raises ValueError on a malformed port
    except ValueError as exc:
        raise ProviderUrlError("provider URL cannot be parsed: %s" % exc) from exc
    if parts.scheme.lower() not in ("http", "https"):
        raise ProviderUrlError("provider URL must use http or https")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ProviderUrlError("provider URL must not carry userinfo")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise ProviderUrlError("provider URL has no host")
    if not allow_link_local:
        # IDNA-map fullwidth/Unicode labels and separators before checking
        # (e.g. １６９。２５４。１６９。２５４ -> 169.254.169.254).
        try:
            ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
        except (UnicodeError, ValueError):
            ascii_host = host
        if ascii_host in _BLOCKED_HOSTNAMES or host in _BLOCKED_HOSTNAMES:
            raise ProviderUrlError("link-local/metadata host refused: %s" % host)
        for address in _addresses_for_host(ascii_host):
            if _blocked_address(address):
                raise ProviderUrlError(
                    "link-local/metadata address refused: %s -> %s" % (host, address))
    return raw


def _origin(url):
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    port = parts.port or (443 if scheme == "https" else 80)
    return (scheme, (parts.hostname or "").lower().rstrip("."), port)


def _read_bounded(response, max_bytes):
    declared = response.headers.get("Content-Length")
    if declared is not None:
        try:
            length = int(declared)
        except (TypeError, ValueError):
            length = None
        if length is not None and length > max_bytes:
            raise ProviderUrlError("provider response declares %d bytes, over the %d byte cap"
                                   % (length, max_bytes))
    chunks, total = [], 0
    for chunk in response.iter_content(chunk_size=8192):
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise ProviderUrlError("provider response exceeded the %d byte cap" % max_bytes)
        chunks.append(chunk)
    return b"".join(chunks)


def bounded_get_json(url, headers=None, timeout=8, max_bytes=MAX_PROVIDER_RESPONSE_BYTES,
                     max_redirects=MAX_PROVIDER_REDIRECTS, allow_link_local=False):
    """GET `url` and return its parsed JSON, bounded in hops, size and host policy.

    Redirects are followed by hand, at most `max_redirects`, and only within
    the original origin so the request headers and the parsed answer cannot
    be steered at another host. Real HTTP responses are streamed; non-Response
    objects (test doubles providing raise_for_status/.json) take the plain path.
    """
    current = validate_provider_url(url, allow_link_local=allow_link_local)
    origin = _origin(current)
    for _ in range(max_redirects + 1):
        response = _http_get(current, headers=headers or {}, timeout=timeout)
        try:
            if not isinstance(response, requests.Response):
                raiser = getattr(response, "raise_for_status", None)
                if callable(raiser):
                    raiser()
                return response.json()
            if response.status_code in _REDIRECT_CODES:
                location = (response.headers.get("Location") or "").strip()
                if not location:
                    raise ProviderUrlError("provider redirect without a Location header")
                target = urljoin(current, location)
            else:
                target = ""
            if not target:
                response.raise_for_status()
                return json.loads(_read_bounded(response, max_bytes))
        finally:
            response.close()
        validate_provider_url(target, allow_link_local=allow_link_local)
        if _origin(target) != origin:
            raise ProviderUrlError("cross-origin provider redirect refused: %s -> %s"
                                   % (current, target))
        current = target
    raise ProviderUrlError("too many provider redirects (more than %d) from %s"
                           % (max_redirects, url))
