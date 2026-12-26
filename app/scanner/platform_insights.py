from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

from app.security import sanitize_text

_WP_THEME_RE = re.compile(r"/wp-content/themes/([a-zA-Z0-9_-]+)/", re.IGNORECASE)
_WP_PLUGIN_RE = re.compile(r"/wp-content/plugins/([a-zA-Z0-9_-]+)/", re.IGNORECASE)
_SHOPIFY_APP_HINTS: tuple[tuple[str, str], ...] = (
    ("klaviyo.com", "Klaviyo"),
    ("judge.me", "Judge.me Reviews"),
    ("loox.io", "Loox Reviews"),
    ("yotpo.com", "Yotpo Reviews"),
    ("stamped.io", "Stamped.io"),
    ("pagefly.io", "PageFly"),
    ("gempages.net", "GemPages"),
    ("rechargepayments.com", "Recharge Subscriptions"),
    ("gorgias.chat", "Gorgias"),
    ("privy.com", "Privy"),
    ("omnisend.com", "Omnisend"),
    ("smile.io", "Smile.io Rewards"),
    ("aftership.com", "AfterShip"),
    ("boldcommerce.com", "Bold Commerce"),
    ("okendo.io", "Okendo Reviews"),
    ("shopify-chat", "Shopify Inbox"),
)
_OIDC_PROVIDER_HINTS: tuple[tuple[str, str], ...] = (
    ("auth0.com", "Auth0"),
    ("clerk.", "Clerk"),
    ("okta.com", "Okta"),
    ("oktapreview.com", "Okta"),
    ("cognito-idp.", "AWS Cognito"),
    ("supabase.co", "Supabase Auth"),
    ("accounts.google.com", "Google Identity"),
    ("login.microsoftonline.com", "Microsoft Entra ID"),
    ("/realms/", "Keycloak"),
    ("firebase", "Firebase Auth"),
)


def extract_platform_insights(
    root_url: str,
    pages: list[dict[str, Any]],
    probes: list[dict[str, Any]],
    manifest: dict[str, Any] | None = None,
    oidc_config: dict[str, Any] | None = None,
    csp_domains: list[dict[str, str]] | None = None,
    checkout_data: dict[str, Any] | None = None,
    technologies: list[dict[str, Any]] | None = None,
    unmatched: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Derive deep platform-specific insights from already-collected signals."""
    insights: dict[str, Any] = {}

    wp_themes: set[str] = set()
    wp_plugins: dict[str, str | None] = {}
    wp_namespaces: list[str] = []
    shopify_apps: set[str] = set()
    shopify_meta: dict[str, Any] = {}
    nextjs_meta: dict[str, Any] = {}
    nuxt_meta: dict[str, Any] = {}

    all_urls: list[str] = []
    for p in pages:
        all_urls.extend(p.get("script_srcs") or [])
        all_urls.extend(p.get("stylesheets") or [])
        all_urls.extend(p.get("iframes") or [])
        for req in p.get("network_requests") or []:
            u = req.get("url")
            if u:
                all_urls.append(str(u))
        html = str(p.get("html") or "")
        for m in _WP_THEME_RE.finditer(html):
            wp_themes.add(m.group(1).lower())
        for m in _WP_PLUGIN_RE.finditer(html):
            wp_plugins.setdefault(m.group(1).lower(), None)

        pm = p.get("platform_meta") or {}
        if pm.get("shopify"):
            shopify_meta.update(pm["shopify"])
        if pm.get("nextjs"):
            nextjs_meta.update(pm["nextjs"])
        if pm.get("nuxt"):
            nuxt_meta.update(pm["nuxt"])

    for raw_url in all_urls:
        low = raw_url.lower()
        for m in _WP_THEME_RE.finditer(raw_url):
            wp_themes.add(m.group(1).lower())
        pm = _WP_PLUGIN_RE.search(raw_url)
        if pm:
            slug = pm.group(1).lower()
            ver = None
            try:
                qs = parse_qs(urlparse(raw_url).query)
                if qs.get("ver"):
                    candidate = qs["ver"][0].strip()
                    if candidate and len(candidate) <= 24:
                        ver = candidate
            except Exception:
                pass
            if slug not in wp_plugins or (ver and not wp_plugins[slug]):
                wp_plugins[slug] = ver
        for needle, app_name in _SHOPIFY_APP_HINTS:
            if needle in low:
                shopify_apps.add(app_name)
        if "/apps/" in low and "shopify" in low:
            shopify_apps.add(sanitize_text(urlparse(raw_url).path.split("/apps/", 1)[1].split("/", 1)[0], 40))

    # Extract WordPress REST namespaces from /wp-json/ probe snippet if JSON
    for pr in probes or []:
        if pr.get("path") == "/wp-json/" and pr.get("found") and pr.get("snippet"):
            snip = str(pr["snippet"])
            try:
                parsed = json.loads(snip)
                if isinstance(parsed, dict) and isinstance(parsed.get("namespaces"), list):
                    wp_namespaces = [sanitize_text(str(n), 60) for n in parsed["namespaces"][:30]]
            except Exception:
                ns_match = re.findall(r'"([a-z0-9_-]+/v\d+)"', snip, re.IGNORECASE)
                if ns_match:
                    wp_namespaces = list(dict.fromkeys(ns_match))[:25]
        if pr.get("path") == "/.well-known/apple-developer-merchantid-domain-association" and pr.get("found"):
            insights["apple_pay_verified_domain"] = True

    if wp_themes or wp_plugins or wp_namespaces:
        insights["wordpress"] = {
            "themes": sorted(wp_themes)[:10],
            "plugins": [
                {"slug": slug, "version": ver}
                for slug, ver in sorted(wp_plugins.items())[:40]
            ],
            "rest_namespaces": wp_namespaces,
        }

    if shopify_meta or shopify_apps:
        insights["shopify"] = {
            "shop": shopify_meta.get("shop"),
            "theme_name": shopify_meta.get("theme_name"),
            "theme_id": shopify_meta.get("theme_id"),
            "currency": shopify_meta.get("currency"),
            "apps": sorted(a for a in shopify_apps if a)[:30],
        }

    # Next.js App Router vs Pages Router hint
    if nextjs_meta or any("/_next/static/" in u for u in all_urls):
        has_next_data = bool(nextjs_meta.get("has_next_data"))
        has_app_chunks = any("/_next/static/chunks/app/" in u for u in all_urls)
        router_type = "App Router" if has_app_chunks else ("Pages Router" if has_next_data else "Unknown")
        insights["nextjs"] = {
            "router_type": router_type,
            "build_id": nextjs_meta.get("build_id"),
            "locale": nextjs_meta.get("locale"),
            "locales": nextjs_meta.get("locales") or [],
            "next_export": nextjs_meta.get("next_export"),
        }

    if nuxt_meta or any("/_nuxt/" in u for u in all_urls):
        insights["nuxt"] = {
            "detected": True,
            "version_hint": nuxt_meta.get("version_hint"),
        }

    if oidc_config and oidc_config.get("issuer"):
        issuer = str(oidc_config["issuer"])
        provider = next(
            (label for needle, label in _OIDC_PROVIDER_HINTS if needle in issuer.lower()),
            "Custom OIDC",
        )
        insights["oidc_auth"] = {
            "issuer": sanitize_text(issuer, 200),
            "provider": provider,
        }

    if manifest and manifest.get("found"):
        insights["pwa_manifest"] = {
            "name": manifest.get("name"),
            "short_name": manifest.get("short_name"),
            "display": manifest.get("display"),
            "start_url": manifest.get("start_url"),
        }

    if checkout_data:
        insights["checkout_data"] = checkout_data

    # Distinguish confirmed live vs domain-verified vs CSP/bundled-only payment gateways.
    _pay_form_ctx_re = re.compile(
        r"(pay|payment|pay-online|payon|checkout|donate|donation|invoice|amount|billing|egift|method|gateway|cardnumber|cvv|vnp_)",
        re.IGNORECASE,
    )
    active_providers: list[str] = []
    domain_verified_providers: list[str] = []
    for tech in technologies or []:
        if tech.get("display_group") != "Payment Providers":
            continue
        name = str(tech.get("name") or "")
        if not name:
            continue
        vlevel = tech.get("verification_level")
        if not vlevel:
            sigs = {str(e.get("signal_type") or "") for e in (tech.get("evidence") or [])}
            if sigs and sigs.issubset({"probe", "dns:TXT (verification)", "dns:TXT", "dns:MX", "dns:NS", "dns:CNAME", "certIssuer"}):
                vlevel = "domain_verified"
            else:
                vlevel = "confirmed_live"
        if vlevel == "domain_verified":
            domain_verified_providers.append(name)
        elif vlevel == "confirmed_live":
            active_providers.append(name)

    bundled_or_csp_only = [
        {"name": str(c.get("name") or ""), "reason": str(c.get("reason") or "Not observed live")}
        for c in (unmatched or {}).get("csp_or_bundled_candidates") or []
        if c.get("display_group") == "Payment Providers" and c.get("name")
    ]

    payment_forms_count = 0
    for p in pages:
        for form in (p.get("payment_forms") or {}).get("forms") or []:
            fields = form.get("fields") or []
            ctx = " ".join([
                str(form.get("action") or ""),
                str(form.get("id") or ""),
                str(form.get("class") or ""),
                " ".join(str(f.get("name") or "") + " " + str(f.get("id") or "") for f in fields),
            ])
            if _pay_form_ctx_re.search(ctx):
                payment_forms_count += 1

    if active_providers or domain_verified_providers or bundled_or_csp_only or payment_forms_count:
        insights["payment_summary"] = {
            "active_providers": sorted(dict.fromkeys(active_providers)),
            "domain_verified_providers": sorted(dict.fromkeys(domain_verified_providers)),
            "bundled_or_csp_only": bundled_or_csp_only,
            "payment_forms_count": payment_forms_count,
        }

    if csp_domains:
        insights["csp_third_party_count"] = len(csp_domains)

    return insights
