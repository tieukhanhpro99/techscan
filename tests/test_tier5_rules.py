from pathlib import Path

from app.scanner.tier5_rules import RuleEngine, parse_pattern


def test_parse_pattern_with_version_and_confidence():
    pat = parse_pattern(r"nginx(?:/([\d.]+))?\;version:\1\;confidence:75")
    assert pat.confidence == 75
    assert pat.regex is not None
    m = pat.regex.search("nginx/1.26.2")
    assert m is not None and m.group(1) == "1.26.2"


def test_rule_engine_multilayer_and_unknown_discovery():
    rules_dir = Path("data/rules")
    engine = RuleEngine()
    engine.load(rules_dir)
    summary = engine.summary()
    assert summary["custom_count"] >= 70
    assert summary["community_count"] >= 20

    signals = {
        "root_url": "https://vnshop.example/",
        "dns_records": {
            "NS": ["ada.ns.cloudflare.com"],
            "MX": ["10 aspmx.l.google.com"],
            "TXT": ["v=spf1 include:sendgrid.net -all"],
        },
        "cert_issuer": "CN=Cloudflare Inc ECC CA-3",
        "robots_txt": "Disallow: /wp-admin/",
        "probes": [{"path": "/wp-json/", "url": "https://vnshop.example/wp-json/", "found": True, "status_code": 200}],
        "pages": [
            {
                "url": "https://vnshop.example/checkout",
                "tier": 4,
                "headers": {
                    "server": "nginx/1.26.2",
                    "cf-ray": "123abc-SGN",
                    "x-custom-vendor": "MysteryEdge/9",
                },
                "cookies": [
                    {"name": "woocommerce_cart_hash", "secure": True, "http_only": False},
                    {"name": "mystery_track_id", "secure": False, "http_only": True},
                ],
                "meta": {"generator": "WordPress 6.7"},
                "html": '<div class="cf-turnstile"></div><div class="woocommerce"></div>',
                "script_srcs": [
                    "https://js.stripe.com/v3/",
                    "https://challenges.cloudflare.com/turnstile/v0/api.js",
                    "https://cdn.unknown-sdk.io/v1/tracker.js",
                ],
                "stylesheets": [],
                "iframes": ["https://payment.momo.vn/v2/gateway"],
                "network_requests": [
                    {"url": "https://pay.payos.vn/checkout", "resource_type": "xhr"},
                    {"url": "https://api.unknown-sdk.io/collect", "resource_type": "fetch"},
                ],
                "js_globals": {"React.version": "18.3.1", "turnstile": True},
            }
        ],
    }

    techs, unmatched = engine.analyze(signals)
    by_name = {t["name"]: t for t in techs}

    assert by_name["WordPress"]["version"] == "6.7"
    assert by_name["WooCommerce"]["display_group"] == "CMS & E-commerce"
    assert by_name["PHP"]["implied_by"]  # implied by WordPress/WooCommerce
    assert by_name["Nginx"]["version"] == "1.26.2"
    assert by_name["Cloudflare"]["display_group"] == "CDN / WAF"
    assert by_name["Cloudflare Turnstile"]["display_group"] == "Anti-bot & CAPTCHA"
    assert by_name["Stripe"]["version"] == "3"
    assert by_name["MoMo"]["display_group"] == "Payment Providers"
    assert by_name["PayOS"]["display_group"] == "Payment Providers"
    assert by_name["React"]["version"] == "18.3.1"
    assert by_name["Google Workspace"]["display_group"] == "DNS / Hosting / Email"
    assert by_name["SendGrid"]["display_group"] == "DNS / Hosting / Email"

    # Layer 3: Unknown / Unmatched SDK discovery
    unknown_domains = {d["domain"] for d in unmatched["unmatched_third_party_domains"]}
    assert "cdn.unknown-sdk.io" in unknown_domains
    assert "api.unknown-sdk.io" in unknown_domains
    assert "js.stripe.com" not in unknown_domains

    unknown_headers = {h["name"] for h in unmatched["interesting_headers"]}
    assert "x-custom-vendor" in unknown_headers

    unknown_cookies = {c["name"] for c in unmatched["interesting_cookies"]}
    assert "mystery_track_id" in unknown_cookies


def test_rule_engine_cookie_privacy_invalid_regex_script_separation_and_dom(tmp_path: Path):
    import json
    from app.scanner.tier5_rules import _match_dom_selector

    (tmp_path / "community").mkdir()
    (tmp_path / "custom").mkdir()
    (tmp_path / "custom" / "test.json").write_text(
        json.dumps(
            {
                "BadCookieRegexTech": {
                    "categories": ["Other"],
                    "cookies": {"[invalid(regex": ""},
                },
                "SecretCookieTech": {
                    "categories": ["Other"],
                    "cookies": {"session_tok": "match_me"},
                },
                "ScriptSrcOnlyTech": {
                    "categories": ["Frontend"],
                    "scriptSrc": ["vendor-bundle\\.js"],
                },
            }
        ),
        encoding="utf-8",
    )
    engine = RuleEngine()
    engine.load(tmp_path)
    techs, _ = engine.analyze(
        {
            "root_url": "https://example.com/",
            "pages": [
                {
                    "url": "https://example.com/",
                    "tier": 3,
                    "cookies": [
                        {"name": "session_tok", "value": "no_match"},
                        {"name": "session_tok", "value": "super_secret_match_me_value"},
                    ],
                    "inline_scripts": ["const note = 'vendor-bundle.js';"],
                    "script_srcs": [],
                }
            ],
        }
    )
    by_name = {t["name"]: t for t in techs}
    assert "SecretCookieTech" in by_name
    assert "super_secret_match_me_value" not in str(by_name["SecretCookieTech"])
    assert "ScriptSrcOnlyTech" not in by_name

    # Combinator selector with bare trailing tag must not match arbitrary <a> elements.
    assert _match_dom_selector("footer a", [{"tag": "a", "id": "", "class": "", "attrs": {}}]) == []
    # Comma-separated specific selector still works.
    els = [{"tag": "div", "id": "", "class": "my-widget", "attrs": {}}]
    assert len(_match_dom_selector("span.missing, div.my-widget", els)) == 1
