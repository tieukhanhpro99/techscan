from __future__ import annotations

import re
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from app.scanner.tier3_browser import (
    BrowserSession,
    attach_network_listeners,
    capture_screenshot,
    extract_page_snapshot,
    scan_page_with_browser,
)
from app.security import SSRFError, sanitize_text, validate_url

# Priority keywords for deep crawling (lower score = higher priority)
_PRIORITY_RULES: list[tuple[int, str, str]] = [
    (1, "cart", r"/(cart|gio-hang|bag|basket)(/|$|\?)"),
    (2, "checkout", r"/(checkout|thanh-toan|pay|payment|order)(/|$|\?)"),
    (3, "product", r"/(product|products|san-pham|item|shop|store|p/|dp/)"),
    (4, "login", r"/(login|signin|sign-in|dang-nhap)(/|$|\?)"),
    (5, "register", r"/(register|signup|sign-up|dang-ky)(/|$|\?)"),
    (6, "pricing", r"/(pricing|plans|bang-gia|gia)(/|$|\?)"),
    (7, "contact", r"/(contact|lien-he|support|help)(/|$|\?)"),
    (8, "account", r"/(account|my-account|profile|tai-khoan)(/|$|\?)"),
]

_EXCLUDED_EXT_RE = re.compile(
    r"\.(?:jpg|jpeg|png|gif|webp|svg|ico|pdf|zip|gz|tar|mp4|mp3|wav|woff2?|ttf|eot|css|js|xml|json)$",
    re.IGNORECASE,
)

_DESTRUCTIVE_URL_RE = re.compile(
    r"/(logout|log-out|signout|sign-out|dang-xuat|delete|remove|cancel|unsubscribe)(/|$|\?)",
    re.IGNORECASE,
)

# HARD STOP safety guard — NEVER click final order/payment/account submission elements.
FORBIDDEN_FINAL_ACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bplace\s+(?:my\s+)?order\b", re.IGNORECASE),
    re.compile(r"\bpay\s+now\b", re.IGNORECASE),
    re.compile(r"\bcomplete\s+(?:order|purchase|payment|checkout)\b", re.IGNORECASE),
    re.compile(r"\bsubmit\s+(?:order|payment)\b", re.IGNORECASE),
    re.compile(r"\bconfirm\s+(?:order|payment|purchase)\b", re.IGNORECASE),
    re.compile(r"\bmake\s+payment\b", re.IGNORECASE),
    re.compile(r"\bfinalize\s+order\b", re.IGNORECASE),
    re.compile(r"\border\s+now\b", re.IGNORECASE),
    re.compile(r"\bpurchase\b", re.IGNORECASE),
    re.compile(r"^\s*pay\s*$", re.IGNORECASE),
    re.compile(r"\bprocess\s+payment\b", re.IGNORECASE),
    re.compile(r"\bcreate\s+account\b", re.IGNORECASE),
    re.compile(r"\bsign\s+up\b", re.IGNORECASE),
    re.compile(r"\bregister\s+now\b", re.IGNORECASE),
    re.compile(r"đặt\s*hàng", re.IGNORECASE),
    re.compile(r"thanh\s*toán\s*ngay", re.IGNORECASE),
    re.compile(r"xác\s*nhận\s*(?:đơn\s*hàng|thanh\s*toán|mua)", re.IGNORECASE),
    re.compile(r"hoàn\s*tất\s*(?:đơn\s*hàng|thanh\s*toán|mua)", re.IGNORECASE),
    re.compile(r"gửi\s*đơn\s*hàng", re.IGNORECASE),
    re.compile(r"tạo\s*tài\s*khoản", re.IGNORECASE),
    re.compile(r"đăng\s*ký\s*ngay", re.IGNORECASE),
)

_ADD_TO_CART_TEXT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\badd\s+to\s+(?:cart|bag|basket)\b", re.IGNORECASE),
    re.compile(r"\bbuy\s+now\b", re.IGNORECASE),
    re.compile(r"thêm\s+vào\s+giỏ(?:\s+hàng)?", re.IGNORECASE),
    re.compile(r"chọn\s+mua", re.IGNORECASE),
    re.compile(r"mua\s+ngay", re.IGNORECASE),
    re.compile(r"cho\s+vào\s+giỏ", re.IGNORECASE),
)

_ADD_TO_CART_CLASS_TOKENS = (
    "add_to_cart_button",
    "single_add_to_cart_button",
    "add-to-cart",
    "btn-add-to-cart",
    "product-form__submit",
    # NOTE: shopify-payment-button (dynamic/express checkout) is intentionally
    # excluded — it can jump straight to payment instead of adding to cart.
)


def is_forbidden_final_action(text: str = "", attrs: dict[str, Any] | None = None, url: str = "") -> bool:
    """Return True if an action/button appears to place an order, charge payment, or register."""
    attrs = attrs or {}
    combined_parts = [
        text or "",
        str(attrs.get("value") or ""),
        str(attrs.get("aria-label") or attrs.get("aria_label") or ""),
        str(attrs.get("title") or ""),
        str(attrs.get("name") or ""),
        str(attrs.get("id") or ""),
    ]
    combined = " ".join(p for p in combined_parts if p).strip()
    if any(pat.search(combined) for pat in FORBIDDEN_FINAL_ACTION_PATTERNS):
        return True

    btn_name = str(attrs.get("name") or "").lower()
    if btn_name in {"place_order", "woocommerce_checkout_place_order", "submit_order", "pay_now"}:
        return True

    action_url = str(attrs.get("formaction") or attrs.get("action") or url or "").lower()
    if any(tok in action_url for tok in ("place-order", "place_order", "complete-order", "submit-payment")):
        return True

    return False


def is_add_to_cart_candidate(text: str = "", attrs: dict[str, Any] | None = None) -> bool:
    """Match multilingual EN/VI Add-to-Cart buttons while strictly rejecting final order buttons."""
    attrs = attrs or {}
    if is_forbidden_final_action(text, attrs):
        return False

    combined = " ".join(
        str(v or "")
        for v in (
            text,
            attrs.get("value"),
            attrs.get("aria-label") or attrs.get("aria_label"),
            attrs.get("title"),
        )
    )
    if any(pat.search(combined) for pat in _ADD_TO_CART_TEXT_PATTERNS):
        return True

    cls = str(attrs.get("class") or "").lower()
    if "shopify-payment-button" in cls:
        return False
    if any(tok in cls for tok in _ADD_TO_CART_CLASS_TOKENS):
        return True

    form_action = str(attrs.get("form_action") or attrs.get("action") or "").lower()
    if "/cart/add" in form_action:
        return True

    return False


def has_ecommerce_signals(pages: list[dict[str, Any]], technologies: list[dict[str, Any]] | None = None) -> bool:
    ecom_names = {
        "woocommerce", "shopify", "magento / adobe commerce", "opencart", "prestashop",
        "haravan", "sapo", "nhanh.vn", "stripe", "paypal", "vnpay", "momo", "zalopay", "onepay",
    }
    if technologies:
        if any(t.get("name", "").lower() in ecom_names for t in technologies):
            return True
    for p in pages:
        links_str = " ".join(p.get("internal_links") or []).lower()
        if any(k in links_str for k in ("/cart", "/checkout", "/product", "/gio-hang", "/thanh-toan")):
            return True
        html_low = (p.get("html") or "").lower()
        if any(k in html_low for k in ("add to cart", "thêm vào giỏ", "add_to_cart", "/cart/add")):
            return True
    return False


def select_priority_pages(
    base_url: str,
    dom_links: list[str],
    sitemap_urls: list[str],
    max_pages: int = 8,
) -> list[tuple[str, str]]:
    """Select prioritized same-site internal URLs for Tier 4 deep crawling."""
    parsed_base = urlparse(base_url)
    base_host = (parsed_base.hostname or "").lower().removeprefix("www.")
    base_dedupe_key = (
        f"{parsed_base.scheme.lower()}://{base_host}"
        f"{parsed_base.path.rstrip('/') or '/'}{'?' + parsed_base.query.lower() if parsed_base.query else ''}"
    )

    candidates: dict[str, tuple[int, str, str]] = {}

    def consider(raw_url: str) -> None:
        if not raw_url:
            return
        abs_url = urljoin(base_url, raw_url.strip())
        parsed = urlparse(abs_url)
        if parsed.scheme.lower() not in {"http", "https"}:
            return
        host = (parsed.hostname or "").lower().removeprefix("www.")
        if host != base_host:
            return
        # Drop fragment for deduplication; normalise www/trailing-slash variants
        clean_url = parsed._replace(fragment="").geturl()
        _p = urlparse(clean_url.lower())
        dedupe_key = (
            f"{_p.scheme}://{(_p.hostname or '').removeprefix('www.')}"
            f"{_p.path.rstrip('/') or '/'}{'?' + _p.query if _p.query else ''}"
        )
        if dedupe_key == base_dedupe_key:
            return
        if _EXCLUDED_EXT_RE.search(parsed.path) or _DESTRUCTIVE_URL_RE.search(parsed.path):
            return

        score = 50
        label = "page"
        full_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        for prio, lbl, pattern in _PRIORITY_RULES:
            if re.search(pattern, full_path, re.IGNORECASE):
                score = prio
                label = lbl
                break
        prev = candidates.get(dedupe_key)
        if prev is None or score < prev[0]:
            candidates[dedupe_key] = (score, label, clean_url)

    for link in dom_links:
        consider(link)
    for sm in sitemap_urls:
        consider(sm)

    ranked = sorted(
        ((v[2], (v[0], v[1])) for v in candidates.values()),
        key=lambda kv: (kv[1][0], len(kv[0]), kv[0]),
    )
    # Diversity cap: avoid filling all slots with only /product/* pages
    selected: list[tuple[str, str]] = []
    label_counts: dict[str, int] = {}
    overflow: list[tuple[str, str]] = []
    for url, (_score, label) in ranked:
        if len(selected) >= max_pages:
            break
        cap = 3 if label == "product" else 2
        if label_counts.get(label, 0) < cap:
            selected.append((url, label))
            label_counts[label] = label_counts.get(label, 0) + 1
        else:
            overflow.append((url, label))

    for item in overflow:
        if len(selected) >= max_pages:
            break
        selected.append(item)

    return selected


def _schedule_response_read(resp, coro_fn) -> None:
    import asyncio as _asyncio

    try:
        _asyncio.get_running_loop().create_task(coro_fn(resp))
    except RuntimeError:
        pass


def _step(step: str, status: str, detail: str, url: str | None = None) -> dict[str, Any]:
    return {
        "step": step,
        "status": status,
        "detail": sanitize_text(detail, 280),
        "url": url,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


async def run_safe_cart_probe(
    session: BrowserSession,
    root_url: str,
    candidate_urls: list[tuple[str, str]],
    save_screenshots: bool = False,
    screenshot_dir: Path | None = None,
    timeout: float = 45.0,
    on_event: Callable[[str], None] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """
    Safely locate an in-stock product -> select first variant -> add to cart ->
    inspect /cart -> inspect first step of /checkout.

    HARD STOP: Never clicks Place Order / Pay Now / Confirm Order / Create Account,
    never submits payment or personal data.
    """
    steps: list[dict[str, Any]] = []
    captured_pages: list[dict[str, Any]] = []
    screenshots: list[dict[str, str]] = []
    result: dict[str, Any] = {
        "status": "failed",
        "reason": "",
        "product_url": None,
        "cart_url": None,
        "checkout_url": None,
        "hard_stop_triggered": False,
        "signals_captured": {"scripts": 0, "iframes": 0, "network_requests": 0},
        "steps": steps,
        "screenshots": screenshots,
    }

    def emit(msg: str) -> None:
        if on_event:
            on_event(msg)

    deadline = time.monotonic() + max(5.0, timeout)
    last_headers: dict[str, str] = {}
    last_status: int | None = None

    def _signals() -> dict[str, int]:
        return {
            "scripts": sum(len(p.get("script_srcs") or []) for p in captured_pages),
            "iframes": sum(len(p.get("iframes") or []) for p in captured_pages),
            "network_requests": len(network_log),
        }

    def _finish() -> tuple[dict[str, Any], list[dict[str, Any]]]:
        result["signals_captured"] = _signals()
        if detected_checkout_data:
            result["detected_checkout_data"] = detected_checkout_data
        return result, captured_pages

    def _remaining_ms(default: int = 15_000) -> int:
        return max(1_000, min(default, int((deadline - time.monotonic()) * 1000)))

    product_candidates = [u for u, lbl in candidate_urls if lbl == "product"][:4]
    cart_candidates = [u for u, lbl in candidate_urls if lbl == "cart"][:2]
    checkout_candidates = [u for u, lbl in candidate_urls if lbl == "checkout"][:2]
    parsed_root = urlparse(root_url)
    origin = f"{parsed_root.scheme}://{parsed_root.netloc}"

    page = await session.context.new_page()
    network_log: list[dict[str, Any]] = []
    attach_network_listeners(page, network_log, max_entries=250)
    detected_checkout_data: dict[str, Any] = {}

    # Passively inspect small JSON responses from cart/checkout endpoints (no PII stored).
    async def _on_cart_response(resp) -> None:
        try:
            rurl = resp.url.lower()
            if not any(k in rurl for k in ("/cart.js", "/wc/store/v1/cart", "/api/cart", "payment_methods", "/checkout")):
                return
            ct = (resp.headers.get("content-type") or "").lower()
            if "json" not in ct:
                return
            raw_text = (await resp.text())[:32_000]
            import json as _json
            data = _json.loads(raw_text)
            if not isinstance(data, dict):
                return
            if data.get("currency"):
                detected_checkout_data["currency"] = sanitize_text(str(data["currency"]), 12)
            if isinstance(data.get("payment_methods"), list):
                detected_checkout_data["payment_methods"] = [
                    sanitize_text(str(m), 60) for m in data["payment_methods"][:20]
                ]
            if isinstance(data.get("totals"), dict) and data["totals"].get("currency_code"):
                detected_checkout_data["currency"] = sanitize_text(str(data["totals"]["currency_code"]), 12)
        except Exception:
            pass

    page.on("response", lambda r: _schedule_response_read(r, _on_cart_response))

    _btn_collector_js = """
        () => {
          const elems = Array.from(document.querySelectorAll('button, input[type="submit"], a[role="button"], a.add_to_cart_button'));
          const out = [];
          for (let i = 0; i < Math.min(elems.length, 150); i++) {
            const el = elems[i];
            const rect = el.getBoundingClientRect();
            if (rect.width === 0 || rect.height === 0 || el.disabled) continue;
            const form = el.closest('form');
            out.push({
              idx: i,
              text: (el.innerText || el.textContent || '').trim().slice(0, 120),
              value: el.getAttribute('value') || '',
              'aria-label': el.getAttribute('aria-label') || '',
              title: el.getAttribute('title') || '',
              name: el.getAttribute('name') || '',
              id: el.getAttribute('id') || '',
              class: (typeof el.className === 'string' ? el.className : ''),
              formaction: el.getAttribute('formaction') || '',
              form_action: form ? (form.getAttribute('action') || '') : ''
            });
          }
          return out;
        }
    """

    try:
        # Step 1: Locate product page (try root first, then discovered product URLs)
        to_try = [root_url, *product_candidates]
        found_btn_handle = None
        chosen_product_url: str | None = None

        for target_url in to_try:
            try:
                await validate_url(target_url, cache=session.dns_cache)
            except SSRFError:
                continue
            if time.monotonic() > deadline:
                steps.append(_step("find_product", "warning", "Cart probe time budget reached.", target_url))
                break
            try:
                _resp = await page.goto(target_url, wait_until="domcontentloaded", timeout=_remaining_ms())
                if _resp:
                    last_status = _resp.status
                    try:
                        last_headers = await _resp.all_headers()
                    except Exception:
                        pass
                try:
                    await page.wait_for_load_state("networkidle", timeout=3500)
                except Exception:
                    pass
            except Exception as exc:
                steps.append(_step("find_product", "warning", f"Could not load {target_url}: {exc}", target_url))
                continue

            # Skip out-of-stock products.
            try:
                page_text = (await page.evaluate("() => (document.body?.innerText || '').slice(0, 4000)")).lower()
                if any(k in page_text for k in ("out of stock", "hết hàng", "sold out", "tạm hết")):
                    steps.append(_step("find_product", "warning", f"Product appears out of stock: {target_url}", page.url))
                    continue
            except Exception:
                pass

            btn_info = await page.evaluate(_btn_collector_js)

            for info in btn_info:
                if is_add_to_cart_candidate(info.get("text", ""), info):
                    found_btn_handle = info
                    chosen_product_url = page.url
                    break
            if found_btn_handle:
                break

        if not found_btn_handle or not chosen_product_url:
            result["status"] = "failed"
            result["reason"] = "No safe in-stock product or Add-to-Cart button found."
            steps.append(_step("find_product", "warning", result["reason"]))
            return _finish()

        result["status"] = "product_found"
        result["product_url"] = chosen_product_url
        steps.append(
            _step(
                "find_product",
                "ok",
                f"Found Add-to-Cart candidate '{found_btn_handle.get('text') or found_btn_handle.get('value')}'",
                chosen_product_url,
            )
        )
        emit(f"Cart probe: found product page {chosen_product_url}")

        # Step 2: Select first available required variant option (scoped to product form/main)
        variant_changed = False
        try:
            selected_variant = await page.evaluate("""
                () => {
                  const scope = document.querySelector('form[action*="cart"], form.cart, form.variations_form, main') || document;
                  const selects = scope.querySelectorAll('select');
                  let changed = 0;
                  for (const sel of selects) {
                    if (sel.disabled || sel.offsetParent === null) continue;
                    const opt = Array.from(sel.options).find(o => o.value && !o.disabled && !/choose|select|chọn/i.test(o.text));
                    if (opt && sel.value !== opt.value) {
                      sel.value = opt.value;
                      sel.dispatchEvent(new Event('change', { bubbles: true }));
                      changed++;
                    }
                  }
                  return changed;
                }
            """)
            if selected_variant:
                variant_changed = True
                steps.append(_step("select_variant", "ok", f"Selected first available option on {selected_variant} variant field(s)", chosen_product_url))
        except Exception:
            pass

        # Swatch/radio/button variant pickers (modern themes have no <select>).
        try:
            clicked_variant = await page.evaluate("""
                () => {
                  const scope = document.querySelector('form[action*="cart"], form.cart, form.variations_form, main') || document;
                  let changed = 0;
                  const radios = Array.from(scope.querySelectorAll('input[type="radio"]:not(:checked):not(:disabled)'));
                  for (const r of radios.slice(0, 6)) {
                    const escaped = r.id && typeof CSS !== 'undefined' && CSS.escape ? CSS.escape(r.id) : '';
                    const lbl = r.closest('label') || (escaped ? document.querySelector(`label[for="${escaped}"]`) : null);
                    const target = lbl || r;
                    if (target && target.offsetParent !== null) { target.click(); changed++; }
                  }
                  if (!changed) {
                    const swatches = Array.from(scope.querySelectorAll(
                      '[class*="swatch"]:not([disabled]), [class*="variant-input"], input[name*="variant"]'
                    )).filter(el => el.offsetParent !== null && !el.disabled && !/sold|out/i.test(el.className || ''));
                    for (const s of swatches.slice(0, 4)) { s.click(); changed++; }
                  }
                  return changed;
                }
            """)
            if clicked_variant:
                variant_changed = True
                steps.append(_step("select_variant", "ok", f"Clicked {clicked_variant} swatch/radio variant option(s)", chosen_product_url))
                await page.wait_for_timeout(700)
        except Exception:
            pass

        # Re-query buttons after variant selection so .nth(idx) cannot go stale on re-render.
        if variant_changed:
            try:
                refreshed = await page.evaluate(_btn_collector_js)
                fresh_btn = next(
                    (info for info in refreshed if is_add_to_cart_candidate(info.get("text", ""), info)),
                    None,
                )
                if fresh_btn is None:
                    result["reason"] = "Add-to-Cart button disappeared or became unsafe after selecting variant."
                    steps.append(_step("add_to_cart", "blocked", result["reason"], chosen_product_url))
                    return _finish()
                found_btn_handle = fresh_btn
            except Exception:
                pass

        # Step 3: Re-verify HARD STOP and click Add-to-Cart
        if is_forbidden_final_action(found_btn_handle.get("text", ""), found_btn_handle):
            result["hard_stop_triggered"] = True
            result["reason"] = "Hard Stop blocked a candidate matching a final order/payment action."
            steps.append(_step("add_to_cart", "blocked", result["reason"], chosen_product_url))
            return _finish()

        try:
            locator = page.locator(
                'button, input[type="submit"], a[role="button"], a.add_to_cart_button'
            ).nth(found_btn_handle["idx"])
            await locator.click(timeout=7000)
            await page.wait_for_timeout(2000)
            try:
                await page.wait_for_load_state("networkidle", timeout=3500)
            except Exception:
                pass
            result["status"] = "added_to_cart"
            steps.append(_step("add_to_cart", "ok", "Clicked Add-to-Cart button safely", page.url))
            emit("Cart probe: added item to cart")
        except Exception as exc:
            result["reason"] = f"Add-to-Cart click failed: {exc}"
            steps.append(_step("add_to_cart", "warning", result["reason"], page.url))
            return _finish()

        # Step 4: Navigate to cart page and capture signals
        cart_url = cart_candidates[0] if cart_candidates else f"{origin}/cart"
        if "/cart" not in page.url.lower() and "gio-hang" not in page.url.lower():
            try:
                await validate_url(cart_url, cache=session.dns_cache)
                _resp = await page.goto(cart_url, wait_until="domcontentloaded", timeout=_remaining_ms())
                if _resp:
                    last_status = _resp.status
                    try:
                        last_headers = await _resp.all_headers()
                    except Exception:
                        pass
                try:
                    await page.wait_for_load_state("networkidle", timeout=3500)
                except Exception:
                    pass
            except Exception as exc:
                steps.append(_step("visit_cart", "warning", f"Could not open cart URL {cart_url}: {exc}", cart_url))

        result["cart_url"] = page.url
        cart_snap = await extract_page_snapshot(
            page,
            network_log=network_log,
            main_response_headers=last_headers,
            main_status=last_status,
            requested_url=cart_url,
            tier=4,
        )
        cart_snap["label"] = "cart"
        captured_pages.append(cart_snap)
        steps.append(_step("visit_cart", "ok", f"Captured cart signals ({len(cart_snap['iframes'])} iframes, {len(cart_snap['script_srcs'])} scripts)", page.url))
        if save_screenshots and screenshot_dir is not None:
            shot = await capture_screenshot(page, screenshot_dir, "cart_probe_cart.jpg", "Cart Page", page.url)
            if shot:
                screenshots.append(shot)

        # Step 5: Navigate to first step of checkout (do NOT submit order or enter payment data)
        checkout_target = checkout_candidates[0] if checkout_candidates else f"{origin}/checkout"
        # Look for a safe link pointing to /checkout without triggering Place Order
        discovered_checkout = await page.evaluate("""
            () => {
              const links = Array.from(document.querySelectorAll('a[href]'));
              for (const a of links) {
                const href = (a.href || '').toLowerCase();
                if (/\\/(checkout|thanh-toan)(\\/|$|\\?)/.test(href)) {
                  return a.href;
                }
              }
              return null;
            }
        """)
        if discovered_checkout:
            checkout_target = discovered_checkout

        try:
            await validate_url(checkout_target, cache=session.dns_cache)
            _resp = await page.goto(checkout_target, wait_until="domcontentloaded", timeout=_remaining_ms())
            if _resp:
                last_status = _resp.status
                try:
                    last_headers = await _resp.all_headers()
                except Exception:
                    pass
            try:
                await page.wait_for_load_state("networkidle", timeout=4000)
            except Exception:
                pass
        except Exception as exc:
            result["reason"] = f"Could not reach checkout step: {exc}"
            steps.append(_step("visit_checkout", "warning", result["reason"], checkout_target))
            return _finish()

        final_checkout_url = page.url
        result["checkout_url"] = final_checkout_url
        low_url = final_checkout_url.lower()
        checkout_host = (urlparse(final_checkout_url).hostname or "").lower().removeprefix("www.")
        root_host = (parsed_root.hostname or "").lower().removeprefix("www.")
        external_redirect = bool(root_host and checkout_host and checkout_host != root_host)
        checkout_snap = await extract_page_snapshot(
            page,
            network_log=network_log,
            main_response_headers=last_headers,
            main_status=last_status,
            requested_url=checkout_target,
            tier=4,
        )
        checkout_snap["label"] = "checkout"
        captured_pages.append(checkout_snap)

        if external_redirect:
            result["status"] = "added_to_cart"
            result["reason"] = (
                f"Checkout navigation redirected to an external host ({checkout_host}); "
                "captured its signals but did not proceed on the payment host."
            )
            steps.append(_step("visit_checkout", "warning", result["reason"], final_checkout_url))
        elif any(k in low_url for k in ("/login", "/signin", "/account/login", "/dang-nhap")):
            result["status"] = "login_required"
            result["reason"] = "Checkout redirected to a login wall; stopped safely without creating an account."
            result["hard_stop_triggered"] = True
            steps.append(_step("visit_checkout", "blocked", result["reason"], final_checkout_url))
        else:
            result["status"] = "checkout_reached"
            result["hard_stop_triggered"] = True
            result["reason"] = (
                "Reached checkout step 1 and captured payment/CAPTCHA SDK signals. "
                "HARD STOP enforced: no order placed and no payment data entered."
            )
            steps.append(_step("hard_stop", "ok", result["reason"], final_checkout_url))
            emit(f"Cart probe: reached checkout {final_checkout_url} (Hard Stop enforced)")

        if save_screenshots and screenshot_dir is not None:
            shot = await capture_screenshot(page, screenshot_dir, "cart_probe_checkout.jpg", "Checkout Step 1 (Hard Stop)", final_checkout_url)
            if shot:
                screenshots.append(shot)

        result["signals_captured"] = {
            "scripts": sum(len(p.get("script_srcs") or []) for p in captured_pages),
            "iframes": sum(len(p.get("iframes") or []) for p in captured_pages),
            "network_requests": len(network_log),
        }
        return _finish()
    except Exception as exc:
        result["reason"] = f"Cart probe aborted: {exc}"
        steps.append(_step("cart_probe", "error", result["reason"], page.url if not page.is_closed() else None))
        return _finish()
    finally:
        try:
            import asyncio as _asyncio

            await _asyncio.wait_for(page.close(), timeout=5.0)
        except Exception:
            pass


async def run_tier4(
    session: BrowserSession,
    root_url: str,
    dom_links: list[str],
    sitemap_urls: list[str],
    depth: str,
    max_pages: int,
    safe_cart_probe: bool,
    save_screenshots: bool,
    screenshot_dir: Path | None,
    timeout: float = 90.0,
    on_event: Callable[[str], None] | None = None,
    js_probe_paths: list[str] | None = None,
    dom_prop_rules: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], dict[str, Any], dict[str, str]]:
    deadline = time.monotonic() + timeout
    crawled_pages: list[dict[str, Any]] = []
    screenshots: list[dict[str, str]] = []
    errors: dict[str, str] = {}
    cart_result: dict[str, Any] = {
        "status": "not_run",
        "reason": "Safe cart probe disabled.",
        "product_url": None,
        "cart_url": None,
        "checkout_url": None,
        "hard_stop_triggered": False,
        "signals_captured": {},
        "steps": [],
        "screenshots": [],
    }

    priority_targets = select_priority_pages(root_url, dom_links, sitemap_urls, max_pages=max_pages)

    if depth == "deep" and priority_targets:
        for idx, (target_url, label) in enumerate(priority_targets, start=1):
            remaining = deadline - time.monotonic()
            if remaining < 5:
                errors["tier4_timeout"] = "Deep crawl time budget reached."
                break
            if on_event:
                on_event(f"Tier 4: crawling [{idx}/{len(priority_targets)}] {label}: {target_url}")
            snap, shot, err = await scan_page_with_browser(
                session=session,
                url=target_url,
                label=f"page_{idx}_{label}",
                tier=4,
                save_screenshots=save_screenshots,
                screenshot_dir=screenshot_dir if save_screenshots else None,
                timeout=min(18.0, remaining),
                js_probe_paths=js_probe_paths,
                dom_prop_rules=dom_prop_rules,
            )
            crawled_pages.append(snap)
            if shot:
                screenshots.append(shot)
            if err:
                errors[f"tier4_page_{idx}"] = err

    if safe_cart_probe:
        remaining = deadline - time.monotonic()
        if remaining >= 8:
            if on_event:
                on_event("Tier 4: starting Safe Cart Probe (Add to Cart → Checkout Hard Stop)")
            cart_result, cart_pages = await run_safe_cart_probe(
                session=session,
                root_url=root_url,
                candidate_urls=priority_targets,
                save_screenshots=save_screenshots,
                screenshot_dir=screenshot_dir,
                timeout=min(45.0, remaining),
                on_event=on_event,
            )
            crawled_pages.extend(cart_pages)
            screenshots.extend(cart_result.get("screenshots") or [])
        else:
            cart_result = {
                **cart_result,
                "status": "failed",
                "reason": "Skipped cart probe due to Tier 4 time budget exhaustion.",
            }

    return crawled_pages, screenshots, cart_result, errors
