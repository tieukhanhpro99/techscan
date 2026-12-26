from __future__ import annotations

import asyncio
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import dns.asyncresolver
import dns.exception
import dns.name
import dns.resolver
from cryptography import x509

from app.data_cidr import lookup_ip_providers
from app.security import is_ip_blocked, sanitize_text

DNS_TYPES = ("A", "AAAA", "CNAME", "NS", "MX", "TXT")

# Common DKIM selector names probed at <selector>._domainkey.<apex>
DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "mail", "s1", "s2", "k1",
    "dkim", "mxvault", "lrs", "m1", "m2", "mandrill", "smtp", "email", "20230601",
    "pic", "key1", "evt1",
)

_VERIFICATION_PATTERNS: list[tuple[str, str]] = [
    ("google-site-verification=", "Google Workspace / Search Console"),
    ("ms=", "Microsoft 365"),
    ("facebook-domain-verification=", "Meta Business"),
    ("apple-domain-verification=", "Apple"),
    ("stripe-verification=", "Stripe"),
    ("zoho-verification=", "Zoho"),
    ("brevo-code:", "Brevo (Sendinblue)"),
    ("sendinblue-code:", "Brevo (Sendinblue)"),
    ("mailgun", "Mailgun"),
    ("postmark", "Postmark"),
    ("atlassian-domain-verification=", "Atlassian"),
    ("slack-domain-verification=", "Slack"),
    ("hubspot-developer-verification=", "HubSpot"),
    ("vercel-domain-verification=", "Vercel"),
    ("_github-challenge", "GitHub"),
    ("klaviyo-site-verification=", "Klaviyo"),
    ("shopify-verification", "Shopify"),
    ("tiktok-developers-site-verification=", "TikTok"),
    ("yandex-verification:", "Yandex"),
    ("bing", "Bing"),
]

_SPF_INCLUDE_MAP: list[tuple[str, str]] = [
    ("_spf.google.com", "Google Workspace"),
    ("spf.protection.outlook.com", "Microsoft 365"),
    ("sendgrid.net", "SendGrid"),
    ("mailgun.org", "Mailgun"),
    ("spf.mtasv.net", "Postmark"),
    ("amazonses.com", "Amazon SES"),
    ("zoho.com", "Zoho Mail"),
    ("zoho.eu", "Zoho Mail"),
    ("servers.mcsv.net", "Mailchimp"),
    ("spf.sendinblue.com", "Brevo"),
    ("spf.brevo.com", "Brevo"),
    ("resend.com", "Resend"),
    ("klaviyo.com", "Klaviyo"),
    ("hubspotemail.net", "HubSpot"),
    ("zendesk.com", "Zendesk"),
    ("freshdesk.com", "Freshdesk"),
    ("salesforce.com", "Salesforce"),
    ("shopify.com", "Shopify"),
    ("cloudflare.net", "Cloudflare Email Routing"),
]

_PROVIDER_HOST_SIGNATURES: list[tuple[str, str, str]] = [
    ("cloudflare.com", "Cloudflare", "DNS / CDN"),
    ("cloudflare.net", "Cloudflare", "DNS / CDN"),
    ("awsdns", "AWS Route 53", "DNS"),
    ("amazonaws.com", "AWS", "Cloud / Hosting"),
    ("cloudfront.net", "AWS CloudFront", "CDN / WAF"),
    ("google.com", "Google Workspace", "Email / Workspace"),
    ("googlemail.com", "Google Workspace", "Email / Workspace"),
    ("googledomains.com", "Google Domains", "DNS"),
    ("aspmx.l.google.com", "Google Workspace", "Email"),
    ("smtp.google.com", "Google Workspace", "Email"),
    ("outlook.com", "Microsoft 365", "Email / Workspace"),
    ("protection.outlook.com", "Microsoft 365", "Email"),
    ("azure-dns", "Microsoft Azure DNS", "DNS"),
    ("azureedge.net", "Azure Front Door / CDN", "CDN / WAF"),
    ("azurefd.net", "Azure Front Door", "CDN / WAF"),
    ("myshopify.com", "Shopify", "E-commerce"),
    ("shops.myshopify.com", "Shopify", "E-commerce"),
    ("vercel-dns.com", "Vercel", "Cloud / Edge"),
    ("vercel-dns", "Vercel", "Cloud / Edge"),
    ("vercel.app", "Vercel", "Cloud / Edge"),
    ("netlify.app", "Netlify", "Cloud / Edge"),
    ("netlify.com", "Netlify", "Cloud / Edge"),
    ("digitalocean.com", "DigitalOcean", "Cloud / Hosting"),
    ("hetzner", "Hetzner", "Cloud / Hosting"),
    ("oraclecloud.com", "Oracle Cloud", "Cloud / Hosting"),
    ("fastly.net", "Fastly", "CDN / WAF"),
    ("akamaiedge.net", "Akamai", "CDN / WAF"),
    ("akamai.net", "Akamai", "CDN / WAF"),
    ("akamaized.net", "Akamai", "CDN / WAF"),
    ("incapdns.net", "Imperva / Incapsula", "CDN / WAF"),
    ("sucuri.net", "Sucuri", "CDN / WAF"),
    ("bunny.net", "BunnyCDN", "CDN / WAF"),
    ("b-cdn.net", "BunnyCDN", "CDN / WAF"),
    ("sendgrid.net", "SendGrid", "Email"),
    ("mailgun.org", "Mailgun", "Email"),
    ("postmarkapp.com", "Postmark", "Email"),
    ("mtasv.net", "Postmark", "Email"),
    ("zoho.com", "Zoho Mail", "Email"),
    ("zoho.eu", "Zoho Mail", "Email"),
    ("mx.zoho", "Zoho Mail", "Email"),
    ("haravan.com", "Haravan", "E-commerce"),
    ("mysapo.net", "Sapo", "E-commerce"),
    ("bizweb.vn", "Sapo", "E-commerce"),
    ("nhanh.vn", "Nhanh.vn", "E-commerce"),
    ("yandex.net", "Yandex Mail", "Email"),
    ("registrar-servers.com", "Namecheap DNS", "DNS"),
    ("domaincontrol.com", "GoDaddy DNS", "DNS"),
    ("nsone.net", "NS1 DNS", "DNS"),
]


def extract_apex_domain(host: str) -> str:
    cleaned = host.strip(".").lower()
    parts = cleaned.split(".")
    if len(parts) <= 2:
        return cleaned
    # Common two-level public suffixes (incl. Vietnam .com.vn, .net.vn, etc.)
    two_level = {
        "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "info.vn", "biz.vn", "ac.vn",
        "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "co.jp", "co.kr",
        "com.sg", "com.br", "co.in", "com.tw", "com.hk",
    }
    if ".".join(parts[-2:]) in two_level and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


async def _query_record(resolver: dns.asyncresolver.Resolver, name: str, rtype: str) -> list[str]:
    try:
        answer = await resolver.resolve(name, rtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers,
            dns.exception.Timeout, dns.exception.DNSException,
            dns.name.LabelTooLong, dns.name.EmptyLabel):
        return []
    except Exception:
        return []
    values: list[str] = []
    for rdata in answer:
        if rtype == "TXT":
            txt = b"".join(getattr(rdata, "strings", ())).decode("utf-8", errors="replace")
            if txt:
                values.append(sanitize_text(txt, 512))
        elif rtype == "MX":
            values.append(f"{rdata.preference} {str(rdata.exchange).rstrip('.')}")
        else:
            values.append(str(rdata).rstrip("."))
    return values


async def resolve_dns(host: str, timeout: float = 10.0) -> dict[str, Any]:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = max(2.0, timeout)
    resolver.timeout = max(1.5, min(5.0, timeout / 2))

    apex = extract_apex_domain(host)
    records: dict[str, list[str]] = {t: [] for t in DNS_TYPES}

    host_tasks = {t: asyncio.create_task(_query_record(resolver, host, t)) for t in DNS_TYPES}
    for rtype, task in host_tasks.items():
        records[rtype] = await task

    # Fallback to apex domain for NS, MX, TXT if subdomain has none
    if apex != host.lower():
        for rtype in ("NS", "MX", "TXT"):
            if not records[rtype]:
                apex_vals = await _query_record(resolver, apex, rtype)
                if apex_vals:
                    records[rtype] = apex_vals

    # Query DMARC record separately
    dmarc = await _query_record(resolver, f"_dmarc.{apex}", "TXT")
    dmarc = [v for v in dmarc if "v=dmarc1" in v.lower()]

    # DKIM: probe common selectors at the apex with its own bounded timeout
    # so slow selectors never discard already-resolved core DNS records.
    dkim_budget = min(3.5, max(1.5, timeout / 2))
    dkim_tasks = {
        sel: asyncio.create_task(_query_record(resolver, f"{sel}._domainkey.{apex}", "TXT"))
        for sel in DKIM_SELECTORS
    }
    dkim: list[dict[str, Any]] = []
    try:
        done, pending = await asyncio.wait(dkim_tasks.values(), timeout=dkim_budget)
        for p in pending:
            p.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        for sel, task in dkim_tasks.items():
            if task not in done or task.cancelled():
                continue
            try:
                raw_vals = task.result()
            except Exception:
                continue
            vals = [v for v in raw_vals if "v=dkim1" in v.lower() or "k=rsa" in v.lower() or "p=" in v.lower()]
            if vals:
                dkim.append({"selector": sel, "records": vals[:2]})
    except Exception:
        for task in dkim_tasks.values():
            task.cancel()

    result = analyze_dns_records(host, apex, records, dmarc, dkim)
    return result


def analyze_dns_records(
    host: str,
    apex: str | None,
    records: dict[str, list[str]],
    dmarc: list[str] | None = None,
    dkim: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    spf_services: list[str] = []
    verification_tokens: list[dict[str, str]] = []
    inferred: list[dict[str, str]] = []
    seen_providers: set[tuple[str, str]] = set()
    seen_spf: set[str] = set()

    def add_provider(provider: str, category: str, source: str) -> None:
        key = (provider, source)
        if key not in seen_providers:
            seen_providers.add(key)
            inferred.append({"provider": provider, "category": category, "source": source})

    for txt in records.get("TXT", []):
        low = txt.lower()
        if low.startswith("v=spf1"):
            for needle, service in _SPF_INCLUDE_MAP:
                if needle in low and service not in seen_spf:
                    seen_spf.add(service)
                    spf_services.append(service)
                    add_provider(service, "Email / SPF", f"SPF include:{needle}")
        for needle, label in _VERIFICATION_PATTERNS:
            if needle in low:
                verification_tokens.append(
                    {"service": label, "token_preview": sanitize_text(txt, 120)}
                )
                add_provider(label, "Verification / SaaS", "TXT verification")

    for rtype in ("NS", "MX", "CNAME"):
        for val in records.get(rtype, []):
            low = val.lower()
            for needle, provider, category in _PROVIDER_HOST_SIGNATURES:
                if needle in low:
                    add_provider(provider, category, f"{rtype}: {val}")

    ips = [*records.get("A", []), *records.get("AAAA", [])]
    asn_matches = lookup_ip_providers(ips)
    for match in asn_matches:
        add_provider(match["provider"], match["category"], f"CIDR {match['cidr']} ({match['ip']})")

    return {
        "host": host,
        "apex_domain": apex,
        "records": records,
        "spf_services": spf_services,
        "dmarc": dmarc or [],
        "dkim": dkim or [],
        "verification_tokens": verification_tokens,
        "inferred_providers": inferred,
        "asn_matches": asn_matches,
        "error": None,
    }


def parse_x509_der(der_bytes: bytes) -> dict[str, Any]:
    cert = x509.load_der_x509_certificate(der_bytes)
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san: list[str] = []
        for name in san_ext.get_values_for_type(x509.DNSName)[:50]:
            san.append(str(name))
        for ip in san_ext.get_values_for_type(x509.IPAddress)[:10]:
            san.append(f"IP:{ip}")
        for uri in san_ext.get_values_for_type(x509.UniformResourceIdentifier)[:10]:
            san.append(f"URI:{uri}")
    except x509.ExtensionNotFound:
        san = []

    issuer_cn = None
    issuer_org = None
    for attr in cert.issuer:
        if attr.oid == x509.oid.NameOID.COMMON_NAME:
            issuer_cn = str(attr.value)
        elif attr.oid == x509.oid.NameOID.ORGANIZATION_NAME:
            issuer_org = str(attr.value)

    now = datetime.now(timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_left = (not_after - now).days

    return {
        "issuer": cert.issuer.rfc4514_string(),
        "issuer_cn": issuer_cn,
        "issuer_org": issuer_org,
        "subject": cert.subject.rfc4514_string(),
        "san": san,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_until_expiry": days_left,
        "within_validity_period": not_before <= now <= not_after,
    }


async def _fetch_tls_once(
    host: str,
    port: int,
    verify: bool,
    timeout: float,
) -> dict[str, Any]:
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
    reader = writer = None
    try:
        conn = asyncio.open_connection(host, port, ssl=ctx, server_hostname=host)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj is None:
            raise ValueError("TLS handshake succeeded without SSL object")
        der = ssl_obj.getpeercert(binary_form=True)
        cipher = ssl_obj.cipher()
        info = parse_x509_der(der) if der else {}
        info.update(
            {
                "host": host,
                "port": port,
                "tls_version": ssl_obj.version(),
                "cipher": cipher[0] if cipher else None,
                "verified": verify,
                "error": None,
            }
        )
        return info
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def inspect_tls(host: str, port: int = 443, timeout: float = 8.0) -> dict[str, Any]:
    try:
        return await _fetch_tls_once(host, port, verify=True, timeout=timeout)
    except ssl.SSLCertVerificationError as verify_err:
        try:
            info = await _fetch_tls_once(host, port, verify=False, timeout=timeout)
            info["error"] = f"Certificate verification failed: {verify_err.verify_message}"
            return info
        except Exception as exc:
            return {"host": host, "port": port, "verified": False, "error": str(exc)}
    except Exception as exc:
        return {"host": host, "port": port, "verified": None, "error": str(exc)}


async def run_tier1(
    url: str,
    timeout: float = 10.0,
    resolved_ips: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, str]]:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    errors: dict[str, str] = {}

    dns_result: dict[str, Any] = {
        "host": host,
        "apex_domain": extract_apex_domain(host) if host else None,
        "records": {},
        "spf_services": [],
        "dmarc": [],
        "dkim": [],
        "verification_tokens": [],
        "inferred_providers": [],
        "asn_matches": [],
        "error": None,
    }
    try:
        dns_result = await asyncio.wait_for(resolve_dns(host, timeout=timeout), timeout=timeout + 1)
    except Exception as exc:
        msg = f"DNS recon error: {exc}"
        dns_result["error"] = msg
        errors["tier1_dns"] = msg

    # Ensure pre-validated IPs are also checked against CIDR table
    if resolved_ips:
        existing_ips = {m["ip"] for m in dns_result.get("asn_matches", [])}
        extra = [ip for ip in resolved_ips if ip not in existing_ips]
        if extra:
            matches = lookup_ip_providers(extra)
            dns_result.setdefault("asn_matches", []).extend(matches)
            for m in matches:
                dns_result.setdefault("inferred_providers", []).append(
                    {"provider": m["provider"], "category": m["category"], "source": f"CIDR {m['cidr']} ({m['ip']})"}
                )

    tls_result: dict[str, Any] | None = None
    # Only connect TLS directly when target IP is verified public (never internal)
    candidate_ips = [
        *dns_result.get("records", {}).get("A", []),
        *dns_result.get("records", {}).get("AAAA", []),
        *(resolved_ips or []),
    ]
    all_safe = bool(candidate_ips) and all(not is_ip_blocked(ip) for ip in candidate_ips)
    if parsed.scheme.lower() == "https" or port == 443:
        if all_safe:
            try:
                tls_result = await asyncio.wait_for(
                    inspect_tls(host, port=port, timeout=min(timeout, 8.0)),
                    timeout=min(timeout, 8.0) + 1,
                )
                if tls_result.get("error") and not tls_result.get("issuer"):
                    errors["tier1_tls"] = str(tls_result["error"])
            except Exception as exc:
                msg = f"TLS recon error: {exc}"
                tls_result = {"host": host, "port": port, "error": msg}
                errors["tier1_tls"] = msg
        else:
            tls_result = {"host": host, "port": port, "error": "Skipped TLS inspection (no safe resolved IP)"}

    return dns_result, tls_result, errors
