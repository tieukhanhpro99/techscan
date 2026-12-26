from pathlib import Path

import pytest
from pydantic import ValidationError

from app.models import ScanRequest
from app.scanner.platform_insights import extract_platform_insights
from app.scanner.tier3_browser import (
    BrowserSession,
    extract_payment_config_hits_from_json,
    should_abort_for_budget,
)
from app.scanner.tier4_crawler import select_priority_pages
from app.scanner.tier5_rules import RuleEngine, _classify_unknown_domain
from app.security import SSRFError, validate_url_syntax


def _load_engine() -> RuleEngine:
    eng = RuleEngine()
    eng.load(Path(__file__).resolve().parent.parent / "data" / "rules")
    return eng


def test_multi_url_whitespace_rejected():
    with pytest.raises(SSRFError, match="whitespace"):
        validate_url_syntax(
            "https://web.charityengine.net/Default.aspx?a=1 https://web.charityengine.net/Default.aspx?b=2"
        )
    with pytest.raises(ValidationError, match="spaces"):
        ScanRequest(
            url="https://web.charityengine.net/Default.aspx?a=1 https://web.charityengine.net/Default.aspx?b=2"
        )
    # Single URL with leading/trailing whitespace is still allowed
    req = ScanRequest(url="  https://example.com/pay  ")
    assert req.url == "https://example.com/pay"


def test_browser_budget_never_aborts_document_or_subframe():
    assert should_abort_for_budget("document", 500, 300) is False
    assert should_abort_for_budget("sub_frame", 500, 300) is False
    assert should_abort_for_budget("script", 300, 300) is True
    assert should_abort_for_budget("xhr", 299, 300) is False

    sess = BrowserSession(max_requests=300)
    sess.request_count = 290
    sess.reserve_budget(250)
    assert sess.max_requests >= 540


def test_classify_unknown_domain_no_roboto_false_positive():
    assert (
        _classify_unknown_domain(
            "fonts.gstatic.com",
            ["https://fonts.gstatic.com/s/roboto/v30/KFOmCnqEu92Fr1Mu4mxK.woff2"],
            {"font"},
        )
        == "Likely CDN / Assets"
    )
    assert (
        _classify_unknown_domain(
            "fts.cardconnect.com",
            ["https://fts.cardconnect.com/itoke/ajax-tokenizer.html"],
            {"iframe"},
        )
        == "Likely Payment"
    )
    assert (
        _classify_unknown_domain(
            "bot.example-shield.com",
            ["https://bot.example-shield.com/check.js"],
            {"script"},
        )
        == "Likely Anti-bot / CAPTCHA"
    )


def test_select_priority_pages_separates_category_vs_product():
    selected = select_priority_pages(
        "https://shop.example/",
        [
            "https://shop.example/shop-by-vehicle/ford",
            "https://shop.example/collections/lights",
            "https://shop.example/products/led-kit",
            "https://shop.example/pay-online",
            "https://shop.example/shop",
        ],
        [],
        max_pages=10,
    )
    by_url = dict(selected)
    assert by_url["https://shop.example/shop-by-vehicle/ford"] == "category"
    assert by_url["https://shop.example/collections/lights"] == "category"
    assert by_url["https://shop.example/shop"] == "category"
    assert by_url["https://shop.example/products/led-kit"] == "product"
    assert by_url["https://shop.example/pay-online"] == "checkout"


def test_extract_payment_config_hits_ignores_disabled_and_secrets():
    sample = {
        "paymentProcessor": "CardConnect",
        "hostedPageUrl": "https://fts.cardconnect.com/itoke/ajax-tokenizer.html",
        "stripePublishableKey": "pk_live_SUPERSECRETEXAMPLEKEY12345",
        "isAdyenEnabled": False,
        "vantivUrl": None,
        "paypalClientId": "",
        "squareApplicationId": "disabled",
    }
    hits = extract_payment_config_hits_from_json(
        "https://na0.meevo.com/egift/egft/settings?tenantId=100558",
        sample,
    )
    providers = {h["provider"] for h in hits}
    assert "CardConnect / CardPointe" in providers
    assert "Stripe" in providers
    assert "Adyen" not in providers
    assert "Worldpay / Vantiv" not in providers
    assert "PayPal" not in providers
    assert "Square" not in providers
    # Never persist raw key values
    assert all("SUPERSECRETEXAMPLEKEY" not in h["detail"] for h in hits)


def test_rule_engine_payment_forms_bundles_xhr_and_new_gateways():
    engine = _load_engine()
    signals = {
        "root_url": "https://shop.example/pay-online",
        "pages": [
            {
                "url": "https://shop.example/pay-online",
                "tier": 3,
                "headers": {},
                "cookies": [],
                "meta": {},
                "html": "<html><body>Pay your invoice</body></html>",
                "script_srcs": [],
                "stylesheets": [],
                "iframes": [],
                "network_requests": [
                    {"url": "https://flex.cybersource.com/microform/bundle/v2/flex-microform.min.js", "resource_type": "script"},
                    {"url": "https://cdn1.affirm.com/js/v2/affirm.js", "resource_type": "script"},
                    {"url": "https://secure.networkmerchants.com/token/Collect.js", "resource_type": "script"},
                    {"url": "https://js.xendit.co/v1/xendit.min.js", "resource_type": "script"},
                    {"url": "https://app.midtrans.com/snap/snap.js", "resource_type": "script"},
                    {"url": "https://newsandbox.payoo.com.vn/v2/pay", "resource_type": "iframe"},
                ],
                "js_globals": {},
                "payment_config_hits": [
                    {
                        "provider": "CardConnect / CardPointe",
                        "url": "https://shop.example/api/settings",
                        "detail": "config paymentProcessor=CardConnect",
                    }
                ],
                "payment_forms": {
                    "forms": [
                        {
                            "action": "https://shop.example/pay-online",
                            "id": "payon",
                            "class": "card form payon-form",
                            "method": "post",
                            "fields": [
                                {"tag": "input", "type": "text", "name": "invoice_number", "id": "", "value": "", "label": "Invoice #"},
                                {"tag": "input", "type": "radio", "name": "method", "id": "m-pp", "value": "paypal", "label": "PayPal"},
                            ],
                        }
                    ],
                    "payLinks": [],
                    "badges": [],
                },
            }
        ],
        "js_bundles": [
            {
                "url": "https://shop.example/main.bundle.js",
                "content": (
                    "HostedPageCardConnect card-connect-form-wrapper "
                    "eprotect.vantiv AdyenCheckout StaxJs MeevoPay"
                ),
            }
        ],
    }

    techs, _ = engine.analyze(signals)
    by_name = {t["name"]: t for t in techs}

    # Direct form option -> primary technologies[] with confirmed_live
    assert "PayPal" in by_name
    assert by_name["PayPal"]["verification_level"] == "confirmed_live"
    assert any(e["signal_type"] == "payment_form_option" for e in by_name["PayPal"]["evidence"])

    # Active XHR config hit -> primary technologies[] with confirmed_live
    assert "CardConnect / CardPointe" in by_name
    assert by_name["CardConnect / CardPointe"]["verification_level"] == "confirmed_live"
    assert any(e["signal_type"] == "xhr_payment_config" and e["confidence"] >= 90 for e in by_name["CardConnect / CardPointe"]["evidence"])

    # Bundled-only gateways moved OUT of primary technologies[] into csp_or_bundled_candidates!
    _, unmatched_res = engine.analyze(signals)
    cand_by_name = {c["name"]: c for c in unmatched_res["csp_or_bundled_candidates"]}
    for bundled_name in ("Worldpay / Vantiv", "Adyen", "Stax / Fattmerchant", "MeevoPay"):
        assert bundled_name not in by_name, f"Bundled-only gateway should not pollute primary techs: {bundled_name}"
        assert bundled_name in cand_by_name, f"Missing bundled gateway candidate: {bundled_name}"
        assert cand_by_name[bundled_name]["signal_type"] == "js_bundle (supported)"
        assert cand_by_name[bundled_name]["confidence"] <= 75

    # Newly added gateways via network -> primary technologies[]
    for gw in ("CyberSource", "Affirm", "NMI", "Xendit", "Midtrans", "Payoo"):
        assert gw in by_name, f"Missing gateway: {gw}"

    # Platform Insights breakdown: Confirmed Active vs Bundled/CSP-only
    insights = extract_platform_insights(
        root_url="https://shop.example/pay-online",
        pages=signals["pages"],
        probes=[],
        technologies=techs,
        unmatched=unmatched_res,
    )
    ps = insights["payment_summary"]
    assert "CardConnect / CardPointe" in ps["active_providers"]
    assert "PayPal" in ps["active_providers"]
    bundled_names = {x["name"] for x in ps["bundled_or_csp_only"]}
    assert "MeevoPay" in bundled_names
    assert "Stax / Fattmerchant" in bundled_names
    assert ps["payment_forms_count"] == 1


def test_magento_precision_mode_filters_csp_and_detects_lazy_recaptcha_and_fraud():
    engine = _load_engine()
    signals = {
        "root_url": "https://plus.thegreatcourses.com/",
        "csp_domains": [
            {"directive": "frame-src", "domain": "braintreegateway.com", "url": "https://braintreegateway.com/"},
            {"directive": "frame-src", "domain": "js.mollie.com", "url": "https://js.mollie.com/"},
            {"directive": "frame-src", "domain": "worldpay.com", "url": "https://worldpay.com/"},
            {"directive": "frame-src", "domain": "zuora.com", "url": "https://zuora.com/"},
            {"directive": "frame-src", "domain": "www.paypal.com", "url": "https://www.paypal.com/"},
            {"directive": "frame-src", "domain": "geostag.cardinalcommerce.com", "url": "https://geostag.cardinalcommerce.com/"},
            {"directive": "script-src", "domain": "unused-vendor.example", "url": "https://unused-vendor.example/"},
        ],
        "pages": [
            {
                "url": "https://plus.thegreatcourses.com/",
                "tier": 3,
                "headers": {},
                "cookies": [{"name": "_abck"}, {"name": "bm_sz"}],
                "meta": {},
                "html": "<html><body>Stream courses</body></html>",
                "script_srcs": [
                    "https://plus.thegreatcourses.com/static/Magento_ReCaptchaWebapiUi/js/jquery-mixin.js",
                    "https://cdn.sift.com/s.js",
                ],
                "stylesheets": [],
                "iframes": [],
                "network_requests": [
                    {"url": "https://cdn.live-widget.example/app.js", "resource_type": "script"},
                ],
                "js_globals": {},
                "payment_forms": {
                    "forms": [
                        {
                            "action": "https://plus.thegreatcourses.com/newsletter",
                            "id": "nl",
                            "class": "newsletter-form",
                            "method": "post",
                            "fields": [{"tag": "input", "type": "email", "name": "email", "id": "", "value": "", "label": ""}],
                        }
                    ],
                    "payLinks": [],
                    "badges": [],
                },
            }
        ],
    }

    techs, unmatched = engine.analyze(signals)
    by_name = {t["name"]: t for t in techs}
    payments = [t["name"] for t in techs if t["display_group"] == "Payment Providers"]
    # ZERO fake CSP-only payment providers in primary list!
    assert payments == []

    # All 5 payment providers + CardinalCommerce cleanly isolated in csp_or_bundled_candidates
    cand_names = {c["name"] for c in unmatched["csp_or_bundled_candidates"]}
    for expected in ("Braintree", "Mollie", "Worldpay / Vantiv", "Zuora", "PayPal", "CardinalCommerce (3DS)"):
        assert expected in cand_names

    # Anti-bot / lazy reCAPTCHA / Fraud detected live
    assert "Akamai Bot Manager" in by_name
    assert "Google reCAPTCHA (Lazy / Module)" in by_name
    assert "Sift" in by_name

    # Unmatched third-party domains contains ONLY live requests (NO CSP-only domains!)
    live_domains = {d["domain"] for d in unmatched["unmatched_third_party_domains"]}
    csp_only = {d["domain"] for d in unmatched["csp_only_domains"]}
    assert "live-widget.example" in live_domains
    assert "unused-vendor.example" not in live_domains
    assert "unused-vendor.example" in csp_only

    # Newsletter form is NOT counted as a payment form
    insights = extract_platform_insights(
        root_url="https://plus.thegreatcourses.com/",
        pages=signals["pages"],
        probes=[],
        technologies=techs,
        unmatched=unmatched,
    )
    assert insights["payment_summary"]["payment_forms_count"] == 0

    # When exact reCAPTCHA Enterprise also loads, generic lazy module is excluded
    signals["pages"][0]["script_srcs"].append("https://www.google.com/recaptcha/enterprise.js?render=abc")
    techs2, _ = engine.analyze(signals)
    names2 = {t["name"] for t in techs2}
    assert "Google reCAPTCHA Enterprise" in names2
    assert "Google reCAPTCHA (Lazy / Module)" not in names2


def test_charityengine_detected_by_url():
    engine = _load_engine()
    techs, _ = engine.analyze(
        {
            "root_url": "https://web.charityengine.net/Default.aspx?tsid=16183",
            "pages": [
                {
                    "url": "https://web.charityengine.net/Default.aspx?tsid=16183",
                    "tier": 2,
                    "headers": {},
                    "cookies": [],
                    "meta": {},
                    "html": "<html><body>Donate</body></html>",
                    "script_srcs": [],
                    "stylesheets": [],
                    "iframes": [],
                    "network_requests": [],
                    "js_globals": {},
                }
            ],
        }
    )
    names = {t["name"] for t in techs}
    assert "CharityEngine" in names


def test_no_payment_false_positives_on_plain_html():
    engine = _load_engine()
    techs, _ = engine.analyze(
        {
            "root_url": "https://example.com",
            "pages": [
                {
                    "url": "https://example.com",
                    "tier": 3,
                    "headers": {"content-type": "text/html"},
                    "cookies": [],
                    "meta": {},
                    "html": "<html><head><title>Example Domain</title></head><body><h1>Example Domain</h1><p>This domain is for use in illustrative examples.</p></body></html>",
                    "script_srcs": [],
                    "stylesheets": [],
                    "iframes": [],
                    "network_requests": [],
                    "js_globals": {},
                    "payment_forms": {"forms": [], "payLinks": [], "badges": []},
                }
            ],
        }
    )
    payments = [t["name"] for t in techs if t["display_group"] == "Payment Providers"]
    assert payments == []
