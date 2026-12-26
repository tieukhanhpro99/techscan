from __future__ import annotations

import asyncio
import codecs
import re
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from app.security import ResolverFunc, SSRFError, sanitize_text, validate_url

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 TechScan/1.0"
)

SECURITY_HEADERS: tuple[tuple[str, int], ...] = (
    ("content-security-policy", 25),
    ("strict-transport-security", 20),
    ("x-frame-options", 15),
    ("x-content-type-options", 15),
    ("referrer-policy", 15),
    ("permissions-policy", 10),
)

READONLY_PROBES: tuple[str, ...] = (
    "/wp-json/",
    "/wp-content/",
    "/wp-login.php",
    "/xmlrpc.php",
    "/feed/",
    "/meta.json",
    "/cart",
    "/checkout",
    "/login",
    "/register",
    "/graphql",
    "/.well-known/apple-developer-merchantid-domain-association",
    "/.well-known/openid-configuration",
    "/manifest.json",
)

MAX_REDIRECTS = 10
MAX_INLINE_SCRIPTS = 30
MAX_INLINE_SCRIPT_CHARS = 8000
MAX_SITEMAP_URLS = 50
PROBE_MAX_BYTES = 16_384


def mmh3_hash32(data: bytes, seed: int = 0) -> int:
    """Pure-Python signed 32-bit MurmurHash3 (x86_32) compatible with Shodan favicon hash."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    rounded_end = length & ~0x3

    for i in range(0, rounded_end, 4):
        k1 = (
            data[i]
            | (data[i + 1] << 8)
            | (data[i + 2] << 16)
            | (data[i + 3] << 24)
        )
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    k1 = 0
    tail = length & 0x3
    if tail == 3:
        k1 ^= data[rounded_end + 2] << 16
    if tail >= 2:
        k1 ^= data[rounded_end + 1] << 8
    if tail >= 1:
        k1 ^= data[rounded_end]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    if h1 & 0x80000000:
        return h1 - 0x100000000
    return h1


def compute_favicon_mmh3(raw_bytes: bytes) -> int:
    # Shodan convention uses base64 with line breaks every 76 chars (codecs.encode).
    b64 = codecs.encode(raw_bytes, "base64")
    return mmh3_hash32(b64)


def analyze_security_headers(headers: dict[str, str]) -> dict[str, Any]:
    lowered = {k.lower(): v for k, v in headers.items()}
    detail: dict[str, dict[str, Any]] = {}
    score = 0
    present_count = 0
    for name, weight in SECURITY_HEADERS:
        raw_val = lowered.get(name, "").strip()
        present = bool(raw_val)
        effective = weight
        note = None
        if present:
            present_count += 1
            low_val = raw_val.lower()
            # Quality checks: presence alone is not a good policy.
            if name == "content-security-policy" and (
                "unsafe-inline" in low_val or "unsafe-eval" in low_val or "*" in low_val.split(";")[0]
            ):
                effective = max(0, weight // 3)
                note = "CSP allows unsafe-inline/eval or wildcard"
            elif name == "strict-transport-security":
                m = re.search(r"max-age\s*=\s*(\d+)", low_val)
                if not m:
                    effective = weight // 2
                    note = "HSTS missing/invalid max-age"
                elif int(m.group(1)) < 15552000:
                    effective = weight // 2
                    note = "HSTS max-age < 180 days"
            elif name == "x-frame-options" and low_val not in {"deny", "sameorigin"} and "allow-from" not in low_val:
                effective = weight // 2
                note = "X-Frame-Options value is not DENY/SAMEORIGIN"
            elif name == "x-content-type-options" and low_val != "nosniff":
                effective = 0
                note = "X-Content-Type-Options is not nosniff"
            score += effective
        detail[name] = {
            "present": present,
            "value": sanitize_text(raw_val, 300) if present else None,
            "weight": weight,
            "effective_weight": effective if present else 0,
            "note": note,
        }

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 30:
        grade = "D"
    else:
        grade = "F"

    return {
        "headers": detail,
        "present_count": present_count,
        "total_checked": len(SECURITY_HEADERS),
        "score": score,
        "grade": grade,
    }


def parse_cookies_from_headers(
    set_cookie_values: list[str], include_values: bool = False
) -> list[dict[str, Any]]:
    """Extract cookie names and security flags.

    Raw values are only included when `include_values=True` (internal rule
    matching); the pipeline strips them before persisting the report.
    """
    cookies: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in set_cookie_values:
        parsed = SimpleCookie()
        try:
            parsed.load(raw)
        except Exception:
            parts = raw.split(";", 1)
            if "=" in parts[0]:
                name, _, val = parts[0].partition("=")
                name = name.strip()
                if name and name not in seen:
                    seen.add(name)
                    low = raw.lower()
                    entry: dict[str, Any] = {
                        "name": sanitize_text(name, 128),
                        "secure": "secure" in low,
                        "http_only": "httponly" in low,
                        "same_site": _extract_samesite(raw),
                    }
                    if include_values:
                        entry["value"] = sanitize_text(val.strip().strip('"'), 80)
                    cookies.append(entry)
            continue

        for name, morsel in parsed.items():
            if not name or name in seen:
                continue
            seen.add(name)
            entry = {
                "name": sanitize_text(name, 128),
                "secure": bool(morsel["secure"]),
                "http_only": bool(morsel["httponly"]),
                "same_site": morsel["samesite"] or None,
                "path": morsel["path"] or "/",
            }
            if include_values:
                entry["value"] = sanitize_text(morsel.value or "", 80)
            cookies.append(entry)
    return cookies


def extract_csp_domains(csp_header: str) -> list[dict[str, str]]:
    """Extract declared external hostnames from Content-Security-Policy directives."""
    if not csp_header:
        return []
    interesting = {"script-src", "script-src-elem", "frame-src", "child-src", "connect-src", "img-src", "default-src"}
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    for raw_dir in csp_header.split(";"):
        parts = raw_dir.strip().split()
        if len(parts) < 2:
            continue
        directive = parts[0].lower()
        if directive not in interesting:
            continue
        for token in parts[1:]:
            tok = token.strip().strip("'\"")
            if not tok or tok in {"self", "none", "unsafe-inline", "unsafe-eval", "data:", "blob:", "https:", "http:", "wss:", "*"}:
                continue
            if tok.startswith(("nonce-", "sha256-", "sha384-", "sha512-", "strict-dynamic")):
                continue
            candidate = tok
            if candidate.startswith("*."):
                candidate = candidate[2:]
            if "://" not in candidate:
                candidate = f"https://{candidate}"
            try:
                host = (urlparse(candidate).hostname or "").lower().strip(".")
                if host.startswith("*."):
                    host = host[2:]
            except Exception:
                continue
            if not host or "." not in host:
                continue
            key = (directive, host)
            if key in seen:
                continue
            seen.add(key)
            out.append({"directive": directive, "domain": host, "url": f"https://{host}/"})
            if len(out) >= 120:
                return out
    return out


def _extract_samesite(raw: str) -> str | None:
    match = re.search(r"samesite\s*=\s*(lax|strict|none)", raw, re.IGNORECASE)
    return match.group(1) if match else None


def extract_html_signals(html: str, base_url: str) -> dict[str, Any]:
    soup = BeautifulSoup(html, "html.parser")
    title = sanitize_text(soup.title.string, 300) if soup.title and soup.title.string else None

    meta: dict[str, str] = {}
    for tag in soup.find_all("meta", limit=250):
        name = (tag.get("name") or tag.get("property") or tag.get("http-equiv") or "").strip().lower()
        content = tag.get("content")
        if name and content:
            meta[name] = sanitize_text(str(content), 400)

    script_srcs: list[str] = []
    inline_scripts: list[str] = []
    for tag in soup.find_all("script", limit=300):
        src = tag.get("src")
        if src:
            script_srcs.append(urljoin(base_url, str(src).strip()))
        elif len(inline_scripts) < MAX_INLINE_SCRIPTS:
            text = tag.get_text().strip()
            if text:
                inline_scripts.append(text[:MAX_INLINE_SCRIPT_CHARS])

    links: list[dict[str, str]] = []
    favicon_url: str | None = None
    stylesheets: list[str] = []
    for tag in soup.find_all("link", limit=200):
        href = str(tag.get("href") or "").strip()
        if not href:
            continue
        rel = tag.get("rel") or []
        rel_str = " ".join(rel).lower() if isinstance(rel, list) else str(rel).lower()
        abs_url = urljoin(base_url, href)
        links.append({"rel": rel_str, "href": abs_url})
        if "stylesheet" in rel_str:
            stylesheets.append(abs_url)
        # Prefer exact rel=icon over apple-touch-icon etc.
        if "icon" in rel_str and (
            not favicon_url or rel_str.strip() == "icon" or "shortcut icon" in rel_str
        ):
            favicon_url = abs_url

    iframes: list[str] = []
    for tag in soup.find_all("iframe", limit=100):
        src = str(tag.get("src") or tag.get("data-src") or "").strip()
        if src and not src.startswith("about:"):
            iframes.append(urljoin(base_url, src))

    internal_links: list[str] = []
    seen_links: set[str] = set()
    base_host = (urlparse(base_url).hostname or "").lower().removeprefix("www.")
    for tag in soup.find_all("a", href=True, limit=400):
        href = str(tag["href"]).strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        abs_url = urljoin(base_url, href)
        parsed = urlparse(abs_url)
        if parsed.scheme.lower() not in {"http", "https"}:
            continue
        link_host = (parsed.hostname or "").lower().removeprefix("www.")
        if link_host == base_host and abs_url not in seen_links:
            seen_links.add(abs_url)
            internal_links.append(abs_url)

    return {
        "title": title,
        "meta": meta,
        "script_srcs": script_srcs,
        "inline_scripts": inline_scripts,
        "stylesheets": stylesheets,
        "links": links,
        "iframes": iframes,
        "internal_links": internal_links,
        "favicon_url": favicon_url,
    }


async def _read_bounded_response(
    client: httpx.AsyncClient,
    url: str,
    max_bytes: int,
    timeout: float,
) -> tuple[httpx.Response, bytes]:
    async with client.stream("GET", url, timeout=timeout) as resp:
        chunks = bytearray()
        async for chunk in resp.aiter_bytes():
            chunks.extend(chunk)
            if len(chunks) >= max_bytes:
                chunks = chunks[:max_bytes]
                break
        return resp, bytes(chunks)


async def fetch_with_ssrf_redirects(
    client: httpx.AsyncClient,
    url: str,
    max_bytes: int,
    timeout: float,
    resolver: ResolverFunc | None = None,
    dns_cache: dict[str, list[str]] | None = None,
) -> tuple[str, httpx.Response, bytes, list[dict[str, Any]]]:
    current_url = url
    redirects: list[dict[str, Any]] = []
    for _ in range(MAX_REDIRECTS + 1):
        await validate_url(current_url, resolver=resolver, cache=dns_cache)
        resp, body = await _read_bounded_response(client, current_url, max_bytes=max_bytes, timeout=timeout)
        if resp.status_code in {301, 302, 303, 307, 308}:
            hop_cookies = resp.headers.get_list("set-cookie")
            location = resp.headers.get("location")
            if not location:
                return current_url, resp, body, redirects
            next_url = urljoin(current_url, location.strip())
            hop: dict[str, Any] = {
                "url": current_url,
                "status_code": resp.status_code,
                "location": next_url,
            }
            if hop_cookies:
                hop["set_cookie"] = hop_cookies
            redirects.append(hop)
            current_url = next_url
            continue
        return current_url, resp, body, redirects
    raise SSRFError(f"Exceeded maximum redirect count ({MAX_REDIRECTS})")


def _parse_robots_txt(text: str) -> dict[str, Any]:
    disallows: list[str] = []
    sitemaps: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        low = stripped.lower()
        if low.startswith("disallow:"):
            val = stripped.split(":", 1)[1].strip()
            if val and len(disallows) < 100:
                disallows.append(sanitize_text(val, 200))
        elif low.startswith("sitemap:"):
            val = stripped.split(":", 1)[1].strip()
            if val and len(sitemaps) < 20:
                sitemaps.append(sanitize_text(val, 300))
    return {
        "found": True,
        "length": len(text),
        "disallows": disallows,
        "sitemaps": sitemaps,
        "preview": sanitize_text(text, 8000),
    }


def _parse_sitemap_xml(text: str) -> dict[str, Any]:
    locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", text, re.IGNORECASE)
    cleaned: list[str] = []
    seen: set[str] = set()
    for loc in locs:
        if loc.startswith(("http://", "https://")) and loc not in seen:
            seen.add(loc)
            cleaned.append(loc)
            if len(cleaned) >= MAX_SITEMAP_URLS:
                break
    return {
        "found": bool(cleaned) or "<urlset" in text.lower() or "<sitemapindex" in text.lower(),
        "url_count": len(locs),
        "urls": cleaned,
    }


def _looks_like_spa_shell(body: bytes, content_type: str) -> bool:
    if "html" not in content_type.lower():
        return False
    text = body[:4000].decode("utf-8", errors="replace").lower()
    has_mount = any(k in text for k in ('id="root"', "id='root'", 'id="app"', 'id="__next"', 'id="__nuxt"'))
    has_real_markers = any(
        k in text for k in ("cart", "checkout", "sign in", "log in", "password", "register", "thanh toán", "giỏ hàng")
    )
    return has_mount and not has_real_markers


async def _run_probe(
    client: httpx.AsyncClient,
    sem: asyncio.Semaphore,
    origin: str,
    path: str,
    resolver: ResolverFunc | None,
    dns_cache: dict[str, list[str]],
) -> dict[str, Any]:
    target = urljoin(origin + "/", path.lstrip("/"))
    async with sem:
        try:
            await validate_url(target, resolver=resolver, cache=dns_cache)
            resp, body = await _read_bounded_response(client, target, max_bytes=PROBE_MAX_BYTES, timeout=4.5)
            ct = resp.headers.get("content-type", "")
            raw_snippet = body[:2000].decode("utf-8", errors="replace")
            snippet = ""
            if resp.status_code == 200 and ("json" in ct.lower() or "xml" in ct.lower() or "text" in ct.lower()):
                snippet = sanitize_text(raw_snippet[:400], 300)
            # Validate probes to avoid SPA catch-all (200) / WAF (403) false positives.
            low_body = raw_snippet.lower()
            is_json_ct = "json" in ct.lower()
            if path == "/wp-json/":
                found = resp.status_code == 200 and (
                    is_json_ct or "wp-json" in low_body or '"name"' in low_body or '"namespaces"' in low_body
                )
            elif path == "/wp-login.php":
                found = resp.status_code == 200 and any(
                    k in low_body for k in ("wp-login", "wordpress", "user_login", "admin-email")
                )
            elif path == "/xmlrpc.php":
                found = "xml-rpc" in low_body or resp.status_code == 405 and "xml" in low_body
            elif path == "/feed/":
                found = resp.status_code == 200 and any(
                    k in low_body for k in ("<rss", "<feed", "atom", "rdf:rdf")
                )
            elif path == "/meta.json":
                found = resp.status_code == 200 and (
                    is_json_ct or "shopify" in low_body or '"name"' in low_body
                )
            elif path == "/wp-content/":
                stripped_body = low_body.strip()
                # WordPress wp-content/index.php normally returns HTTP 200 with an empty body
                # ("Silence is golden"), while directory listings contain "index of" / "wp-content".
                found = resp.status_code == 200 and (
                    not stripped_body
                    or "index of" in low_body
                    or "wp-content" in low_body
                ) and not _looks_like_spa_shell(body, ct)
            elif path == "/graphql":
                found = resp.status_code in {200, 400, 405} and any(
                    k in low_body for k in ("graphql", '"errors"', '"data"')
                )
            elif path == "/.well-known/apple-developer-merchantid-domain-association":
                # Apple Pay domain association is a hex-encoded payload (no HTML).
                found = resp.status_code == 200 and "html" not in ct.lower() and len(body) >= 32
            elif path == "/.well-known/openid-configuration":
                found = resp.status_code == 200 and (is_json_ct or '"issuer"' in low_body)
            elif path == "/manifest.json":
                found = resp.status_code == 200 and (is_json_ct or '"start_url"' in low_body or '"short_name"' in low_body)
            else:  # /cart /checkout /login /register
                found = resp.status_code in {200, 301, 302, 307, 308, 401, 403} and (
                    resp.status_code != 200 or not _looks_like_spa_shell(body, ct)
                )
            return {
                "path": path,
                "url": target,
                "status_code": resp.status_code,
                "content_type": sanitize_text(ct, 100) if ct else None,
                "found": bool(found),
                "snippet": snippet or None,
                "error": None,
            }
        except Exception as exc:
            return {
                "path": path,
                "url": target,
                "status_code": None,
                "content_type": None,
                "found": False,
                "snippet": None,
                "error": sanitize_text(str(exc), 160),
            }


async def run_tier2(
    url: str,
    timeout: float = 20.0,
    max_response_bytes: int = 2_097_152,
    proxy_url: str | None = None,
    resolver: ResolverFunc | None = None,
    dns_cache: dict[str, list[str]] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    cache = dns_cache if dns_cache is not None else {}
    errors: dict[str, str] = {}
    client_kwargs: dict[str, Any] = {
        "http2": transport is None,
        "follow_redirects": False,
        "verify": True,
        "headers": {"User-Agent": DEFAULT_USER_AGENT, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
        "limits": httpx.Limits(max_connections=12, max_keepalive_connections=6),
    }
    if proxy_url:
        client_kwargs["proxy"] = proxy_url
    if transport is not None:
        client_kwargs["transport"] = transport

    result: dict[str, Any] = {
        "final_url": url,
        "status_code": None,
        "http_version": None,
        "redirect_chain": [],
        "headers": {},
        "set_cookie_raw": [],
        "cookies": [],
        "security_headers": analyze_security_headers({}),
        "html": "",
        "html_signals": {},
        "robots_txt": {"found": False},
        "sitemap_xml": {"found": False, "url_count": 0, "urls": []},
        "security_txt": {"found": False},
        "favicon": {"found": False},
        "csp_domains": [],
        "manifest": {"found": False},
        "oidc_config": None,
        "probes": [],
    }

    async with httpx.AsyncClient(**client_kwargs) as client:
        try:
            final_url, resp, body, redirects = await asyncio.wait_for(
                fetch_with_ssrf_redirects(
                    client,
                    url,
                    max_bytes=max_response_bytes,
                    timeout=min(timeout, 12.0),
                    resolver=resolver,
                    dns_cache=cache,
                ),
                timeout=timeout,
            )
            result["final_url"] = final_url
            result["status_code"] = resp.status_code
            result["http_version"] = resp.http_version
            result["redirect_chain"] = redirects
            # Join multi-value headers instead of collapsing to the last one.
            headers_dict: dict[str, str] = {}
            for k, v in resp.headers.items():
                kl = k.lower()
                headers_dict[kl] = f"{headers_dict[kl]}, {v}" if kl in headers_dict else v
            result["headers"] = headers_dict
            set_cookies = list(resp.headers.get_list("set-cookie"))
            for hop in redirects:
                set_cookies.extend(hop.pop("set_cookie", []) or [])
            result["set_cookie_raw"] = set_cookies
            _cookies_all = parse_cookies_from_headers(set_cookies, include_values=True)
            result["cookies_with_values"] = _cookies_all
            result["cookies"] = [
                {k: v for k, v in c.items() if k != "value"} for c in _cookies_all
            ]
            result["security_headers"] = analyze_security_headers(headers_dict)
            csp_val = headers_dict.get("content-security-policy", "") or headers_dict.get("content-security-policy-report-only", "")
            result["csp_domains"] = extract_csp_domains(csp_val)
            content_type = headers_dict.get("content-type", "").lower()
            if "html" in content_type or "xml" in content_type or not content_type or body.lstrip().startswith(b"<"):
                html_text = body.decode(resp.encoding or "utf-8", errors="replace")
                result["html"] = html_text
                result["html_signals"] = extract_html_signals(html_text, final_url)
        except SSRFError:
            raise
        except Exception as exc:
            errors["tier2_http"] = sanitize_text(str(exc), 250)
            return result, errors

        parsed = urlparse(result["final_url"])
        origin = f"{parsed.scheme}://{parsed.netloc}"

        async def _fetch_meta_file(path: str, max_b: int = 200_000) -> tuple[int, str, bytes] | None:
            target = urljoin(origin + "/", path.lstrip("/")) if not path.startswith(("http://", "https://")) else path
            try:
                await validate_url(target, resolver=resolver, cache=cache)
                _, r, b, _ = await fetch_with_ssrf_redirects(
                    client, target, max_bytes=max_b, timeout=5.0, resolver=resolver, dns_cache=cache
                )
                return r.status_code, r.headers.get("content-type", ""), b
            except Exception:
                return None

        favicon_candidate = result.get("html_signals", {}).get("favicon_url") or "/favicon.ico"
        robots_res, sitemap_res, sec_res, fav_res = await asyncio.gather(
            _fetch_meta_file("/robots.txt", 100_000),
            _fetch_meta_file("/sitemap.xml", 400_000),
            _fetch_meta_file("/.well-known/security.txt", 32_000),
            _fetch_meta_file(favicon_candidate, 250_000),
            return_exceptions=True,
        )

        if isinstance(robots_res, tuple) and robots_res[0] == 200:
            text = robots_res[2].decode("utf-8", errors="replace")
            if "user-agent" in text.lower() or "sitemap" in text.lower() or "disallow" in text.lower():
                result["robots_txt"] = _parse_robots_txt(text)

        if isinstance(sitemap_res, tuple) and sitemap_res[0] == 200:
            result["sitemap_xml"] = _parse_sitemap_xml(sitemap_res[2].decode("utf-8", errors="replace"))
        elif result["robots_txt"].get("sitemaps"):
            alt = await _fetch_meta_file(result["robots_txt"]["sitemaps"][0], 400_000)
            if isinstance(alt, tuple) and alt[0] == 200:
                result["sitemap_xml"] = _parse_sitemap_xml(alt[2].decode("utf-8", errors="replace"))

        if not (isinstance(sec_res, tuple) and sec_res[0] == 200):
            alt_sec = await _fetch_meta_file("/security.txt", 32_000)
            if isinstance(alt_sec, tuple) and alt_sec[0] == 200:
                sec_res = alt_sec
        if isinstance(sec_res, tuple) and sec_res[0] == 200:
            sec_text = sec_res[2].decode("utf-8", errors="replace")
            if "contact:" in sec_text.lower() or "policy:" in sec_text.lower():
                result["security_txt"] = {
                    "found": True,
                    "preview": sanitize_text(sec_text, 1000),
                }

        # Sitemap index: follow the first child sitemap to collect real page URLs.
        sm = result.get("sitemap_xml") or {}
        sm_text = ""
        if isinstance(sitemap_res, tuple) and sitemap_res[0] == 200:
            sm_text = sitemap_res[2].decode("utf-8", errors="replace")
        if "<sitemapindex" in sm_text.lower() and sm.get("urls"):
            child = sm["urls"][0]
            child_res = await _fetch_meta_file(child, 400_000)
            if isinstance(child_res, tuple) and child_res[0] == 200:
                child_parsed = _parse_sitemap_xml(child_res[2].decode("utf-8", errors="replace"))
                if child_parsed.get("urls"):
                    result["sitemap_xml"] = child_parsed

        if isinstance(fav_res, tuple) and fav_res[0] == 200 and fav_res[2]:
            fav_ct = fav_res[1].lower()
            if "html" not in fav_ct:
                fav_url = (
                    favicon_candidate
                    if favicon_candidate.startswith(("http://", "https://"))
                    else urljoin(origin + "/", favicon_candidate.lstrip("/"))
                )
                result["favicon"] = {
                    "found": True,
                    "url": fav_url,
                    "content_type": sanitize_text(fav_res[1], 100),
                    "size_bytes": len(fav_res[2]),
                    "mmh3_hash": compute_favicon_mmh3(fav_res[2]),
                }

        sem = asyncio.Semaphore(4)
        probe_tasks = [
            _run_probe(client, sem, origin, path, resolver=resolver, dns_cache=cache)
            for path in READONLY_PROBES
        ]
        try:
            probes = await asyncio.wait_for(asyncio.gather(*probe_tasks), timeout=12.0)
            result["probes"] = list(probes)
            for pr in result["probes"]:
                if pr.get("path") == "/.well-known/openid-configuration" and pr.get("found") and pr.get("snippet"):
                    try:
                        import json as _json
                        oidc = _json.loads(pr["snippet"])
                        if isinstance(oidc, dict) and oidc.get("issuer"):
                            result["oidc_config"] = {"issuer": sanitize_text(str(oidc["issuer"]), 200)}
                    except Exception:
                        m = re.search(r'"issuer"\s*:\s*"([^"]+)"', str(pr["snippet"]))
                        if m:
                            result["oidc_config"] = {"issuer": sanitize_text(m.group(1), 200)}
                elif pr.get("path") == "/manifest.json" and pr.get("found") and pr.get("snippet"):
                    try:
                        import json as _json
                        man = _json.loads(pr["snippet"])
                        if isinstance(man, dict):
                            result["manifest"] = {
                                "found": True,
                                "name": sanitize_text(str(man.get("name") or ""), 120) or None,
                                "short_name": sanitize_text(str(man.get("short_name") or ""), 60) or None,
                                "display": sanitize_text(str(man.get("display") or ""), 40) or None,
                                "start_url": sanitize_text(str(man.get("start_url") or ""), 200) or None,
                            }
                    except Exception:
                        result["manifest"] = {"found": True}
        except Exception as exc:
            errors["tier2_probes"] = sanitize_text(str(exc), 200)

    return result, errors
