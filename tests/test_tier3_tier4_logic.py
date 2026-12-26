import pytest

from app.scanner.tier3_browser import detect_challenges, is_hard_block_page
from app.scanner.tier4_crawler import (
    is_add_to_cart_candidate,
    is_forbidden_final_action,
    select_priority_pages,
)


def test_detect_challenges_and_blocks():
    cf = detect_challenges(
        status_code=403,
        headers={"cf-mitigated": "challenge"},
        cookies=[],
        html="<html><script src='/cdn-cgi/challenge-platform/h/b/orchestrate'></script></html>",
        title="Just a moment...",
        network_urls=[],
        iframe_urls=[],
    )
    assert "Cloudflare JS Challenge" in cf
    assert is_hard_block_page(403, cf, "short") is True

    dd = detect_challenges(
        status_code=403,
        headers={"x-datadome": "protected"},
        cookies=[{"name": "datadome"}],
        html="",
        title="",
        network_urls=["https://geo.captcha-delivery.com/captcha/"],
        iframe_urls=[],
    )
    assert "DataDome" in dd

    # Passive Akamai / PX sensor cookies on HTTP 200 full HTML must NOT be flagged as blocking challenges
    passive_200 = detect_challenges(
        status_code=200,
        headers={},
        cookies=[{"name": "_abck"}, {"name": "bm_sz"}, {"name": "_px3"}],
        html="<html><body>" + ("x" * 20_000) + "</body></html>",
        title="Shop Home",
        network_urls=[],
        iframe_urls=[],
    )
    assert passive_200 == []

    # Active blocks (403 / _sec/verify / press & hold) MUST be flagged
    active_akamai = detect_challenges(
        status_code=403,
        headers={"server": "AkamaiGHost"},
        cookies=[{"name": "_abck"}],
        html="<html><title>Access Denied</title></html>",
        title="Access Denied",
        network_urls=[],
        iframe_urls=[],
    )
    assert "Akamai Bot Manager" in active_akamai

    captchas = detect_challenges(
        status_code=200,
        headers={},
        cookies=[],
        html='<div class="g-recaptcha"></div><div class="h-captcha"></div>Press & Hold',
        title="Shop",
        network_urls=[
            "https://challenges.cloudflare.com/turnstile/v0/api.js",
            "https://api.geetest.com/get.php",
            "https://token.awswaf.com/abc/challenge.js",
            "https://client-api.arkoselabs.com/fc/gt2/",
        ],
        iframe_urls=["https://www.google.com/recaptcha/api2/anchor"],
    )
    for expected in (
        "PerimeterX / HUMAN",
        "Cloudflare Turnstile",
        "Google reCAPTCHA",
        "hCaptcha",
        "GeeTest",
        "AWS WAF",
        "Arkose Labs / FunCaptcha",
    ):
        assert expected in captchas


def test_select_priority_pages():
    base = "https://shop.example/"
    dom_links = [
        "https://shop.example/about",
        "https://shop.example/product/item-1",
        "https://shop.example/product/item-2",
        "https://shop.example/cart",
        "https://shop.example/checkout",
        "https://shop.example/logout",
        "https://shop.example/image.png",
        "https://external.example/checkout",
    ]
    sitemap = [
        "https://shop.example/login",
        "https://shop.example/pricing",
        "https://shop.example/contact",
    ]
    selected = select_priority_pages(base, dom_links, sitemap, max_pages=5)
    urls = [u for u, _ in selected]
    assert "https://shop.example/cart" == urls[0]
    assert "https://shop.example/checkout" == urls[1]
    assert "https://shop.example/logout" not in urls
    assert "https://shop.example/image.png" not in urls
    assert "https://external.example/checkout" not in urls
    assert len(selected) == 5

    # Root www/non-www deduplication
    dedup = select_priority_pages(
        "https://www.shop.example/",
        ["https://shop.example/", "https://shop.example", "https://shop.example/cart"],
        [],
        max_pages=5,
    )
    assert [u for u, _ in dedup] == ["https://shop.example/cart"]


def test_aria_label_key_variants_for_hard_stop():
    assert is_forbidden_final_action("", {"aria_label": "Place Order"}) is True
    assert is_forbidden_final_action("", {"aria-label": "Place Order"}) is True
    assert is_add_to_cart_candidate("", {"aria_label": "Add to cart"}) is True
    assert is_add_to_cart_candidate("", {"aria-label": "Add to cart"}) is True


@pytest.mark.asyncio
async def test_run_safe_cart_probe_no_recursion_and_hard_stop():
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, patch
    from app.scanner.tier4_crawler import run_safe_cart_probe

    class FakePage:
        url = "https://shop.example/product/a"

        def on(self, *_args):
            pass

        def is_closed(self):
            return False

        async def goto(self, target, **_kwargs):
            self.url = target
            return SimpleNamespace(status=200, all_headers=AsyncMock(return_value={}))

        async def wait_for_load_state(self, *_args, **_kwargs):
            pass

        async def evaluate(self, script):
            if "document.body?.innerText" in script:
                return "In stock"
            if "querySelectorAll('button" in script:
                # Only a button whose aria-label is "Place Order" -> must be rejected safely!
                return [{"idx": 0, "text": "Continue", "aria-label": "Place Order", "class": "add_to_cart_button"}]
            return []

        async def close(self):
            pass

    class FakeContext:
        async def new_page(self):
            return FakePage()

    fake_session = SimpleNamespace(context=FakeContext(), dns_cache={"shop.example": ["93.184.216.34"]})

    async def fake_validate(url, cache=None):
        return url, ["93.184.216.34"]

    with patch("app.scanner.tier4_crawler.validate_url", side_effect=fake_validate):
        result, pages = await run_safe_cart_probe(
            session=fake_session,
            root_url="https://shop.example/product/a",
            candidate_urls=[],
            save_screenshots=False,
            screenshot_dir=None,
            timeout=10.0,
        )
    assert result["status"] == "failed"
    assert pages == []
    assert result["signals_captured"]["network_requests"] == 0


@pytest.mark.parametrize(
    "text,attrs",
    [
        ("Place Order", {}),
        ("Pay Now", {}),
        ("Complete order", {}),
        ("Confirm Payment", {}),
        ("Submit order", {}),
        ("Đặt hàng", {}),
        ("Thanh toán ngay", {}),
        ("Xác nhận đơn hàng", {}),
        ("Hoàn tất thanh toán", {}),
        ("Create Account", {}),
        ("Tạo tài khoản", {}),
        ("Continue", {"name": "woocommerce_checkout_place_order"}),
    ],
)
def test_hard_stop_rejects_final_actions(text: str, attrs: dict):
    assert is_forbidden_final_action(text, attrs) is True
    assert is_add_to_cart_candidate(text, attrs) is False


@pytest.mark.parametrize(
    "text,attrs",
    [
        ("Add to cart", {}),
        ("Thêm vào giỏ hàng", {}),
        ("Chọn mua", {}),
        ("Mua ngay", {}),
        ("Order", {"class": "single_add_to_cart_button"}),
        ("Submit", {"form_action": "/cart/add"}),
    ],
)
def test_add_to_cart_candidates_en_and_vi(text: str, attrs: dict):
    assert is_forbidden_final_action(text, attrs) is False
    assert is_add_to_cart_candidate(text, attrs) is True
