from datetime import datetime, timedelta, timezone

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding

from app.data_cidr import lookup_ip_providers
from app.scanner.tier1_network import analyze_dns_records, extract_apex_domain, parse_x509_der
from app.scanner.tier2_http import (
    analyze_security_headers,
    compute_favicon_mmh3,
    extract_html_signals,
    mmh3_hash32,
    parse_cookies_from_headers,
    run_tier2,
)
from app.security import SSRFError


def test_apex_and_cidr_lookup():
    assert extract_apex_domain("www.shop.example.com.vn") == "example.com.vn"
    assert extract_apex_domain("api.sub.example.com") == "example.com"
    matches = lookup_ip_providers(["104.16.132.229", "140.238.1.1", "23.227.38.65"])
    providers = {m["provider"] for m in matches}
    assert "Cloudflare" in providers
    assert "Oracle Cloud" in providers
    assert "Shopify" in providers


def test_dns_analysis_spf_and_verification():
    records = {
        "A": ["104.16.132.229"],
        "AAAA": [],
        "CNAME": ["shops.myshopify.com"],
        "NS": ["ada.ns.cloudflare.com"],
        "MX": ["10 aspmx.l.google.com"],
        "TXT": [
            "v=spf1 include:_spf.google.com include:sendgrid.net -all",
            "google-site-verification=abc123",
            "stripe-verification=xyz",
        ],
    }
    report = analyze_dns_records("www.shop.example", "shop.example", records, dmarc=["v=DMARC1; p=reject"])
    assert "Google Workspace" in report["spf_services"]
    assert "SendGrid" in report["spf_services"]
    providers = {p["provider"] for p in report["inferred_providers"]}
    assert {"Cloudflare", "Shopify", "Google Workspace", "SendGrid", "Stripe"}.issubset(providers)
    assert len(report["verification_tokens"]) == 2


def test_x509_der_parsing():
    key = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([
        x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test CA"),
        x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "Test Org"),
    ])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .issuer_name(name)
        .subject_name(name)
        .serial_number(1)
        .public_key(key.public_key())
        .not_valid_before(now - timedelta(days=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("shop.example")]), False)
        .sign(key, None)
    )
    info = parse_x509_der(cert.public_bytes(Encoding.DER))
    assert info["issuer_cn"] == "Test CA"
    assert info["issuer_org"] == "Test Org"
    assert info["san"] == ["shop.example"]
    assert info["within_validity_period"] is True


def test_mmh3_and_security_headers_and_cookies():
    assert isinstance(mmh3_hash32(b"hello"), int)
    # Known deterministic check for empty input
    assert mmh3_hash32(b"") == 0
    fav_hash = compute_favicon_mmh3(b"\x89PNG\r\n\x1a\nfakeicon")
    assert isinstance(fav_hash, int)

    sec = analyze_security_headers({
        "Content-Security-Policy": "default-src 'self'",
        "Strict-Transport-Security": "max-age=31536000",
        "X-Content-Type-Options": "nosniff",
    })
    assert sec["present_count"] == 3
    assert sec["score"] == 60
    assert sec["grade"] == "C"

    cookies = parse_cookies_from_headers([
        "__cf_bm=super-secret-value; HttpOnly; Secure; SameSite=None; Path=/",
        "laravel_session=another-secret; HttpOnly",
    ])
    assert {c["name"] for c in cookies} == {"__cf_bm", "laravel_session"}
    # Ensure secret values are never persisted in cookie metadata
    assert "super-secret-value" not in str(cookies)
    assert "another-secret" not in str(cookies)


@pytest.mark.asyncio
async def test_tier2_mock_http_redirects_probes_and_ssrf_block():
    async def public_resolver(_host: str, _port: int | None):
        return ["93.184.216.34"]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if str(request.url) == "http://store.example/":
            return httpx.Response(301, headers={"Location": "https://store.example/"})
        if path == "/":
            return httpx.Response(
                200,
                headers={
                    "Content-Type": "text/html; charset=utf-8",
                    "Server": "nginx/1.26.2",
                    "X-Content-Type-Options": "nosniff",
                    "Set-Cookie": "PHPSESSID=secret123; HttpOnly",
                },
                text=(
                    "<html><head><title>Demo Shop</title>"
                    "<meta name='generator' content='WordPress 6.7'>"
                    "<link rel='icon' href='/favicon.ico'></head>"
                    "<body><a href='/cart'>Cart</a><script src='https://js.stripe.com/v3/'></script></body></html>"
                ),
            )
        if path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /wp-admin/\nSitemap: https://store.example/sitemap.xml")
        if path == "/sitemap.xml":
            return httpx.Response(200, text="<urlset><url><loc>https://store.example/product/a</loc></url></urlset>")
        if path == "/.well-known/security.txt":
            return httpx.Response(200, text="Contact: mailto:sec@store.example")
        if path == "/favicon.ico":
            return httpx.Response(200, headers={"Content-Type": "image/x-icon"}, content=b"ICOFAKEBYTES")
        if path in {"/wp-json/", "/cart"}:
            return httpx.Response(200, headers={"Content-Type": "application/json"}, text='{"ok":true}')
        return httpx.Response(404)

    res, errs = await run_tier2(
        "http://store.example/",
        resolver=public_resolver,
        transport=httpx.MockTransport(handler),
    )
    assert not errs
    assert res["final_url"] == "https://store.example/"
    assert len(res["redirect_chain"]) == 1
    assert res["robots_txt"]["found"] is True
    assert res["sitemap_xml"]["urls"] == ["https://store.example/product/a"]
    assert res["security_txt"]["found"] is True
    assert res["favicon"]["found"] is True and isinstance(res["favicon"]["mmh3_hash"], int)
    assert "secret123" not in str(res["cookies"])
    found_paths = {p["path"] for p in res["probes"] if p["found"]}
    assert "/wp-json/" in found_paths and "/cart" in found_paths

    # Verify redirect to metadata IP is blocked by SSRF guard
    def ssrf_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    with pytest.raises(SSRFError):
        await run_tier2(
            "https://evil.example/",
            resolver=public_resolver,
            transport=httpx.MockTransport(ssrf_handler),
        )


def test_extract_html_signals():
    html = """
    <html><head><title>Hi</title><meta property="og:site_name" content="Shop"></head>
    <body>
      <script src="/app.js"></script>
      <script>window.x = 1;</script>
      <iframe src="https://pay.vnpay.vn/widget"></iframe>
      <a href="/product/1">Product</a>
      <a href="https://other.example/x">External</a>
    </body></html>
    """
    sigs = extract_html_signals(html, "https://store.example/")
    assert sigs["title"] == "Hi"
    assert sigs["meta"]["og:site_name"] == "Shop"
    assert "https://store.example/app.js" in sigs["script_srcs"]
    assert "https://pay.vnpay.vn/widget" in sigs["iframes"]
    assert sigs["internal_links"] == ["https://store.example/product/1"]
