import json
from pathlib import Path

from app.scanner.platform_insights import extract_platform_insights
from app.scanner.tier3_browser import extract_runtime_checkout_payment_hits
from app.scanner.tier4_crawler import select_priority_pages
from app.scanner.tier5_rules import RuleEngine


def _load_engine() -> RuleEngine:
    eng = RuleEngine()
    eng.load(Path(__file__).resolve().parent.parent / "data" / "rules")
    return eng


def test_blocked_page_suppresses_app_false_positives_and_keeps_dns():
    engine = _load_engine()
    techs, _ = engine.analyze(
        {
            "root_url": "https://diy.bloodcancerunited.org/give/f6926234/#!/donation/checkout",
            "dns_records": {
                "CNAME": ["vanity.classy.org"],
                "NS": ["dakota.ns.cloudflare.com"],
                "MX": ["10 us-smtp-inbound-1.mimecast.com"],
                "TXT": ["amazonses:XZUKoGoJa41zEgPxZbKo0nr1J36TA5BVFrq78IQR8j8="],
            },
            "pages": [
                {
                    "url": "https://diy.bloodcancerunited.org/give/f6926234/#!/donation/checkout",
                    "tier": 3,
                    "is_blocked_page": True,
                    "headers": {
                        "server": "cloudflare",
                        "cf-mitigated": "challenge",
                        "cf-ray": "a6ffedcc0fc049f3-SIN",
                    },
                    "cookies": [{"name": "__cf_bm"}],
                    "html": "<html><title>Just a moment...</title><body>/donation/checkout ng-app</body></html>",
                    "script_srcs": ["https://challenges.cloudflare.com/turnstile/v0/api.js"],
                    "network_requests": [
                        {"url": "https://challenges.cloudflare.com/turnstile/v0/api.js", "resource_type": "script"}
                    ],
                }
            ],
        }
    )
    by_name = {t["name"]: t for t in techs}
    assert "AngularJS" not in by_name
    assert "Cart Functionality" not in by_name
    assert "Classy (GoFundMe Pro)" in by_name
    assert by_name["Classy (GoFundMe Pro)"]["verification_level"] == "domain_verified"
    assert "Mimecast" in by_name
    assert "Amazon SES" in by_name
    assert "Cloudflare" in by_name
    assert "Cloudflare Bot Management" in by_name
    assert "Cloudflare Turnstile" in by_name


def test_weighted_scoring_and_weak_community_filter(tmp_path: Path):
    (tmp_path / "community").mkdir()
    (tmp_path / "custom").mkdir()
    (tmp_path / "community" / "comm.json").write_text(
        json.dumps(
            {
                "WeakPay": {"cats": [41], "html": "paybox"},
                "WeakCMS": {"cats": [1], "html": "mycms"},
                "StrongTool": {
                    "cats": [10],
                    "scriptSrc": ["cdn\\.strongtool\\.example/app\\.js"],
                    "meta": {"generator": "StrongTool"},
                },
            }
        ),
        encoding="utf-8",
    )
    eng = RuleEngine()
    eng.load(tmp_path)
    techs, unmatched = eng.analyze(
        {
            "root_url": "https://demo.example/",
            "pages": [
                {
                    "url": "https://demo.example/",
                    "tier": 3,
                    "html": "<html><body>paybox mycms</body></html>",
                    "meta": {"generator": "StrongTool 2.0"},
                    "script_srcs": ["https://cdn.strongtool.example/app.js"],
                }
            ],
        }
    )
    by_name = {t["name"]: t for t in techs}
    cands = {c["name"]: c for c in unmatched["csp_or_bundled_candidates"]}
    # Weak single community HTML payment match isolated from primary technologies[]
    assert "WeakPay" not in by_name
    assert "WeakPay" in cands
    assert cands["WeakPay"]["confidence"] <= 55
    # Weak single community CMS HTML match kept with capped confidence
    assert "WeakCMS" in by_name
    assert by_name["WeakCMS"]["confidence"] <= 55
    # Strong multi-signal match remains 100%
    assert "StrongTool" in by_name
    assert by_name["StrongTool"]["confidence"] == 100


def test_zero_extra_request_signals_and_edge_vs_origin():
    engine = _load_engine()
    rt_hits = extract_runtime_checkout_payment_hits(
        "https://shop.example/checkout",
        {
            "magento_payment_methods": ["braintree_cc_vault", "paypal_express"],
            "woocommerce_payment_methods": ["stripe"],
        },
    )
    hit_provs = {h["provider"] for h in rt_hits}
    assert {"Braintree", "PayPal", "Stripe"} <= hit_provs

    pages = [
        {
            "url": "https://shop.example/",
            "tier": 3,
            "headers": {"server": "cloudflare", "cf-ray": "123-SIN", "x-magento-vary": "abc", "server-timing": "varnish;dur=4"},
            "cookies": [],
            "html": "<html><body>app</body></html>",
            "script_srcs": ["https://shop.example/OneSignalSDKWorker.js"],
            "stylesheets": [],
            "iframes": [],
            "network_requests": [
                {"url": "wss://ws-us2.pusher.com/app/12345", "resource_type": "websocket"}
            ],
            "websockets": ["wss://ws-us2.pusher.com/app/12345"],
            "service_workers": ["https://shop.example/OneSignalSDKWorker.js"],
            "json_ld_types": ["Organization", "Product"],
            "css_var_prefixes": ["--tw-", "--chakra-"],
            "platform_meta": {"nextjs": {"has_next_f": True}},
            "payment_config_hits": rt_hits,
            "js_globals": {"__next_f": True},
        }
    ]
    techs, _ = engine.analyze({"root_url": "https://shop.example/", "pages": pages})
    names = {t["name"] for t in techs}
    assert "Pusher" in names
    assert "OneSignal" in names
    assert "Tailwind CSS" in names
    assert "Chakra UI" in names
    assert "Next.js" in names
    assert {"Braintree", "PayPal", "Stripe"} <= names

    insights = extract_platform_insights(
        root_url="https://shop.example/",
        pages=pages,
        probes=[],
        technologies=techs,
        dns={
            "records": {"CNAME": ["shops.myshopify.com"]},
            "asn_matches": [{"ip": "104.18.0.1", "provider": "Cloudflare", "category": "CDN / WAF", "asn": "AS13335"}],
        },
        headers={"cf-ray": "123-SIN", "x-magento-vary": "abc", "server-timing": "varnish;dur=4"},
    )
    assert insights["nextjs"]["router_type"] == "App Router"
    assert insights["json_ld_types"] == ["Organization", "Product"]
    assert insights["realtime_and_pwa"]["websocket_count"] == 1
    assert "Cloudflare" in " ".join(insights["edge_vs_origin"]["edge"])
    assert "Magento 2" in insights["edge_vs_origin"]["origin"]
    assert "CNAME: shops.myshopify.com" in insights["edge_vs_origin"]["origin"]
    assert insights["edge_vs_origin"]["server_timing"] == "varnish;dur=4"


def test_select_priority_pages_preserves_spa_hash_routes():
    selected = select_priority_pages(
        "https://site.example/",
        [
            "https://site.example/give/123/#!/donation/checkout",
            "https://site.example/#/cart",
            "https://site.example/about#team",
        ],
        [],
        max_pages=10,
    )
    by_url = dict(selected)
    assert by_url["https://site.example/#/cart"] == "cart"
    assert by_url["https://site.example/give/123/#!/donation/checkout"] == "checkout"
    assert "https://site.example/about" in by_url
    assert "https://site.example/about#team" not in by_url
