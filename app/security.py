from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from collections.abc import Awaitable, Callable
from urllib.parse import ParseResult, urlparse

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PROXY_SCHEMES = {"http", "https", "socks5", "socks5h"}

BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("2001:db8::/32"),
)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

ResolverFunc = Callable[[str, int | None], Awaitable[list[str]]]


class SSRFError(ValueError):
    """Raised when a URL or resolved IP violates SSRF protections."""


def sanitize_text(val: str | None, max_len: int = 500) -> str:
    if not val:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub("", str(val)).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1] + "…"
    return cleaned


def is_ip_blocked(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True

    for net in BLOCKED_NETWORKS:
        if ip.version == net.version and ip in net:
            return True
    return False


def validate_url_syntax(url: str) -> ParseResult:
    if not url or not isinstance(url, str):
        raise SSRFError("URL must be a non-empty string")
    cleaned = url.strip()
    if re.search(r"\s", cleaned):
        raise SSRFError("URL must not contain whitespace (did you paste multiple URLs?)")
    try:
        parsed = urlparse(cleaned)
        # Accessing .port / .hostname can raise ValueError (malformed IPv6, bad port)
        _port = parsed.port
        _host = parsed.hostname
    except ValueError as exc:
        raise SSRFError(f"Malformed URL: {exc}") from exc
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise SSRFError(f"Disallowed URL scheme: {parsed.scheme or '<empty>'}")
    if not _host:
        raise SSRFError("URL must contain a valid hostname")
    if _port is not None and not (1 <= _port <= 65535):
        raise SSRFError(f"Invalid URL port: {_port}")
    if parsed.username or parsed.password:
        raise SSRFError("URLs containing embedded credentials are not allowed")
    host = parsed.hostname.lower()
    if host in {"localhost", "localhost.localdomain", "metadata.google.internal"}:
        raise SSRFError(f"Blocked hostname: {host}")
    if host.endswith(".localhost") or host.endswith(".local"):
        raise SSRFError(f"Blocked local hostname: {host}")
    return parsed


def validate_proxy_url(proxy_url: str | None) -> str | None:
    if not proxy_url:
        return None
    cleaned = proxy_url.strip()
    if not cleaned:
        return None
    try:
        parsed = urlparse(cleaned)
        _port = parsed.port
        _host = parsed.hostname
    except ValueError as exc:
        raise ValueError(f"Malformed proxy URL: {exc}") from exc
    if parsed.scheme.lower() not in ALLOWED_PROXY_SCHEMES:
        raise ValueError(
            f"Unsupported proxy scheme '{parsed.scheme}'. Allowed: http, https, socks5, socks5h."
        )
    if not _host:
        raise ValueError("Proxy URL must include a hostname.")
    if _port is not None and not (1 <= _port <= 65535):
        raise ValueError(f"Invalid proxy port: {_port}")
    return cleaned


async def _default_resolve(host: str, port: int | None) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await asyncio.wait_for(
        loop.getaddrinfo(host, port or 80, type=socket.SOCK_STREAM), timeout=8.0
    )
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip = sockaddr[0]
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    return ips


async def validate_url(
    url: str,
    resolver: ResolverFunc | None = None,
    cache: dict[str, list[str]] | None = None,
) -> tuple[str, list[str]]:
    """Validate URL syntax, resolve DNS, and reject any private/reserved IP."""
    parsed = validate_url_syntax(url)
    host = parsed.hostname
    assert host is not None
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

    # Check if hostname is already an IP literal
    try:
        literal = ipaddress.ip_address(host)
        ip_str = str(literal)
        if is_ip_blocked(ip_str):
            raise SSRFError(f"Blocked IP address: {ip_str}")
        return url, [ip_str]
    except ValueError as exc:
        if isinstance(exc, SSRFError):
            raise

    cache_key = host.lower()
    if cache is not None and cache_key in cache:
        ips = cache[cache_key]
    else:
        resolve_fn = resolver or _default_resolve
        try:
            ips = await resolve_fn(host, port)
        except OSError as exc:
            raise SSRFError(f"DNS resolution failed for {host}: {exc}") from exc
        if not ips:
            raise SSRFError(f"No IP addresses resolved for {host}")
        if cache is not None:
            cache[cache_key] = ips

    for ip in ips:
        if is_ip_blocked(ip):
            raise SSRFError(f"Blocked target IP {ip} resolved from {host}")

    return url, ips
