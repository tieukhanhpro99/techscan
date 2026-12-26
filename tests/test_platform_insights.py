from app.scanner.platform_insights import extract_platform_insights
from app.scanner.tier2_http import extract_csp_domains


def test_extract_csp_domains():
    csp = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://js.stripe.com https://*.cloudflare.com 'nonce-abc'; "
        "frame-src https://pay.vnpay.vn blob:; "
        "connect-src https://api.sentry.io data:"
    )
    domains = extract_csp_domains(csp)
    dom_set = {(d["directive"], d["domain"]) for d in domains}
    assert ("script-src", "js.stripe.com") in dom_set
    assert ("script-src", "cloudflare.com") in dom_set
    assert ("frame-src", "pay.vnpay.vn") in dom_set
    assert ("connect-src", "api.sentry.io") in dom_set
    assert all("nonce-" not in d["domain"] for d in domains)


def test_extract_platform_insights_wp_shopify_next_oidc():
    insights = extract_platform_insights(
        root_url="https://demo.example/",
        pages=[
            {
                "html": '<link href="/wp-content/themes/astra/style.css">',
                "script_srcs": [
                    "https://demo.example/wp-content/plugins/elementor/assets/js/frontend.js?ver=3.25.1",
                    "https://demo.example/wp-content/plugins/woocommerce/assets/js/wc.js?ver=9.4.0",
                    "https://demo.example/_next/static/chunks/app/layout-abc.js",
                    "https://static.klaviyo.com/onsite/js/klaviyo.js",
                ],
                "stylesheets": [],
                "iframes": [],
                "network_requests": [],
                "platform_meta": {
                    "shopify": {"shop": "demo.myshopify.com", "theme_name": "Dawn", "currency": "USD"},
                    "nextjs": {"has_next_data": False, "build_id": "b123"},
                },
            }
        ],
        probes=[
            {
                "path": "/wp-json/",
                "found": True,
                "snippet": '{"name":"Demo","namespaces":["oembed/1.0","wc/v3","yoast/v1"]}',
            },
            {
                "path": "/.well-known/apple-developer-merchantid-domain-association",
                "found": True,
            },
        ],
        manifest={"found": True, "name": "Demo PWA", "display": "standalone", "start_url": "/"},
        oidc_config={"issuer": "https://tenant.auth0.com/"},
        csp_domains=[{"directive": "script-src", "domain": "js.stripe.com", "url": "https://js.stripe.com/"}],
        checkout_data={"currency": "VND", "payment_methods": ["vnpay", "momo"]},
    )

    assert insights["apple_pay_verified_domain"] is True
    assert insights["wordpress"]["themes"] == ["astra"]
    assert {"slug": "elementor", "version": "3.25.1"} in insights["wordpress"]["plugins"]
    assert "wc/v3" in insights["wordpress"]["rest_namespaces"]
    assert insights["shopify"]["theme_name"] == "Dawn"
    assert "Klaviyo" in insights["shopify"]["apps"]
    assert insights["nextjs"]["router_type"] == "App Router"
    assert insights["oidc_auth"]["provider"] == "Auth0"
    assert insights["pwa_manifest"]["name"] == "Demo PWA"
    assert insights["checkout_data"]["currency"] == "VND"
