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
    attach_payment_config_sniffer,
    attach_websocket_listener,
    capture_screenshot,
    extract_page_snapshot,
    scan_page_with_browser,
)
from app.security import SSRFError, sanitize_text, validate_url

# Priority keywords for deep crawling (lower score = higher priority)
_PRIORITY_RULES: list[tuple[int, str, str]] = [
    (1, "cart", r"/(cart|gio-hang|bag|basket)(/|$|\?)"),
    (2, "checkout", r"/(checkout|thanh-toan|pay|pay-online|payment|donate|donation|invoice|billing|order|egift|subscribe|subscription|start-free-trial|free-trial|trial|join)(/|$|\?)"),
    (3, "product", r"/(product|products|san-pham|item|items|p/|dp/|pd/|sku/)"),
    (4, "category", r"/(category|categories|collection|collections|catalog|danh-muc|shop-by-[^/]+|shop|store)(/|$|\?)"),
    (5, "login", r"/(login|signin|sign-in|dang-nhap|customer/account/login)(/|$|\?)"),
    (6, "register", r"/(register|signup|sign-up|dang-ky|customer/account/create)(/|$|\?)"),
    (7, "pricing", r"/(pricing|plans|bang-gia|gia)(/|$|\?)"),
    (8, "contact", r"/(contact|lien-he|support|help)(/|$|\?)"),
    (9, "account", r"/(account|my-account|profile|tai-khoan)(/|$|\?)"),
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
        if any(k in links_str for k in ("/cart", "/checkout", "/product", "/gio-hang", "/thanh-toan", "/pay-online", "/donate", "/egift", "/pricing")):
            return True
        html_low = (p.get("html") or "").lower()
        if any(k in html_low for k in ("add to cart", "thêm vào giỏ", "add_to_cart", "/cart/add", "invoice_number", "payment_method", "pay-online", "egift")):
            return True
        pf = p.get("payment_forms") or {}
        if pf.get("payLinks"):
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
        # Keep SPA hash-routes (#/... or #!/...) intact; strip normal anchor fragments.
        frag = parsed.fragment or ""
        is_hash_route = frag.startswith("/") or frag.startswith("!/")
        clean_url = parsed.geturl() if is_hash_route else parsed._replace(fragment="").geturl()
        _p = urlparse(clean_url.lower())
        hash_suffix = f"#{_p.fragment}" if is_hash_route and _p.fragment else ""
        dedupe_key = (
            f"{_p.scheme}://{(_p.hostname or '').removeprefix('www.')}"
            f"{_p.path.rstrip('/') or '/'}{'?' + _p.query if _p.query else ''}{hash_suffix}"
        )
        if dedupe_key == base_dedupe_key:
            return
        if _EXCLUDED_EXT_RE.search(parsed.path) or _DESTRUCTIVE_URL_RE.search(parsed.path):
            return

        score = 50
        label = "page"
        full_path = parsed.path + (f"?{parsed.query}" if parsed.query else "") + (f"#{frag}" if is_hash_route else "")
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


async def _detect_direct_payment_form(page) -> bool:
    """Return True if the current page already contains a direct payment/invoice/donation form or payment iframe."""
    try:
        return bool(await page.evaluate("""
            () => {
              const payFieldRe = /(invoice|amount|donate|donation|payment|pay[_-]?method|gateway|card[_-]?number|cvv|billing|egift)/i;
              const payUrlRe = /(stripe|paypal|braintree|adyen|square|clover|authorize|cardconnect|cardpointe|worldpay|vantiv|cybersource|elavon|converge|nmi|vnpay|momo|zalopay|onepay|payos|donorbox|givebutter|charityengine)/i;
              for (const f of Array.from(document.querySelectorAll('form')).slice(0, 15)) {
                const fMeta = [f.action || '', f.id || '', typeof f.className === 'string' ? f.className : ''].join(' ');
                let score = 0;
                if (/pay|donate|checkout|invoice|billing|egift/i.test(fMeta)) score++;
                for (const el of Array.from(f.querySelectorAll('input, select')).slice(0, 30)) {
                  const meta = [el.name || '', el.id || '', el.getAttribute('placeholder') || ''].join(' ');
                  if (payFieldRe.test(meta)) score++;
                  const t = (el.getAttribute('type') || '').toLowerCase();
                  if ((t === 'radio' || el.tagName === 'SELECT') && /method|gateway|provider|pay/i.test(meta)) score += 2;
                }
                if (score >= 2) return true;
              }
              for (const ifr of Array.from(document.querySelectorAll('iframe')).slice(0, 30)) {
                const src = ifr.src || ifr.getAttribute('src') || ifr.getAttribute('data-src') || '';
                if (payUrlRe.test(src)) return true;
              }
              return false;
            }
        """))
    except Exception:
        return False


async def _extract_product_links_from_category(page, base_url: str, max_links: int = 3) -> list[str]:
    """1-hop drill-down helper: find likely individual product links on a category/listing page."""
    parsed_base = urlparse(base_url)
    base_host = (parsed_base.hostname or "").lower().removeprefix("www.")
    try:
        raw_links = await page.evaluate("""
            () => {
              const out = [];
              const seen = new Set();
              const containers = document.querySelectorAll(
                '[class*="product" i], [class*="item" i], [class*="card" i], article, main li'
              );
              for (const c of Array.from(containers).slice(0, 120)) {
                const a = c.querySelector('a[href]');
                if (!a || !a.href || !/^https?:\\/\\//i.test(a.href)) continue;
                const href = a.href.split('#')[0];
                if (seen.has(href)) continue;
                seen.add(href);
                const text = (c.innerText || '').slice(0, 200);
                const hasPrice = /\\$\\s*\\d|₫|\\bUSD\\b|\\bVND\\b|\\badd to cart\\b/i.test(text);
                out.push({ href, hasPrice });
                if (out.length >= 60) break;
              }
              return out;
            }
        """)
    except Exception:
        return []

    skip_re = re.compile(
        r"/(category|categories|collection|collections|catalog|danh-muc|shop-by-|cart|gio-hang|checkout|login|signin|register|signup|account|my-account|logout|contact|about|faq|blog|news|policy|terms|privacy)(/|$|\?)",
        re.IGNORECASE,
    )
    current_clean = page.url.split("#")[0].rstrip("/")
    scored: list[tuple[int, str]] = []
    seen_urls: set[str] = set()
    for item in raw_links or []:
        href = str(item.get("href") or "").strip()
        if not href or href in seen_urls:
            continue
        p = urlparse(href)
        if p.scheme.lower() not in {"http", "https"}:
            continue
        h = (p.hostname or "").lower().removeprefix("www.")
        if h != base_host:
            continue
        if href.rstrip("/") == current_clean:
            continue
        if _EXCLUDED_EXT_RE.search(p.path) or _DESTRUCTIVE_URL_RE.search(p.path) or skip_re.search(p.path):
            continue
        segs = [s for s in p.path.split("/") if s]
        if not segs:
            continue
        score = 30
        if re.search(r"/(product|products|san-pham|item|p|dp|pd|sku)/", p.path, re.IGNORECASE):
            score -= 15
        if item.get("hasPrice"):
            score -= 10
        if len(segs) >= 2:
            score -= 5
        seen_urls.add(href)
        scored.append((score, href))

    scored.sort(key=lambda kv: (kv[0], -len(kv[1])))
    return [u for _, u in scored[:max_links]]


async def _safely_probe_payment_method_tabs(page, steps: list[dict[str, Any]]) -> None:
    """Safely toggle non-submit payment method radios/tabs to trigger lazy payment SDKs."""
    try:
        candidates = await page.evaluate("""
            () => {
              const hint = /(pay|method|gateway|provider|billing|checkout)/i;
              const els = Array.from(document.querySelectorAll('input[type="radio"], [role="tab"]'));
              const out = [];
              for (let i = 0; i < Math.min(els.length, 60); i++) {
                const el = els[i];
                if (el.disabled || el.offsetParent === null) continue;
                const parent = el.closest('form, [class*="pay" i], [class*="checkout" i], [role="tablist"]') || el.parentElement;
                const meta = [
                  el.getAttribute('name') || '',
                  el.getAttribute('id') || '',
                  typeof el.className === 'string' ? el.className : '',
                  parent ? (parent.className && typeof parent.className === 'string' ? parent.className : '') : ''
                ].join(' ');
                if (!hint.test(meta)) continue;
                let labelText = '';
                if (el.id) {
                  try {
                    const esc = (typeof CSS !== 'undefined' && CSS.escape) ? CSS.escape(el.id) : el.id;
                    const l = document.querySelector(`label[for="${esc}"]`);
                    if (l) labelText = (l.innerText || l.textContent || '').trim().slice(0, 80);
                  } catch (_) {}
                }
                if (!labelText) {
                  const pl = el.closest('label');
                  labelText = pl ? (pl.innerText || pl.textContent || '').trim().slice(0, 80) : (el.innerText || '').trim().slice(0, 80);
                }
                out.push({
                  idx: i,
                  tag: el.tagName.toLowerCase(),
                  text: labelText,
                  value: el.getAttribute('value') || '',
                  name: el.getAttribute('name') || '',
                  id: el.getAttribute('id') || '',
                  'aria-label': el.getAttribute('aria-label') || '',
                  checked: Boolean(el.checked || el.getAttribute('aria-selected') === 'true'),
                });
              }
              return out;
            }
        """)
    except Exception:
        return

    toggled = 0
    toggled_labels: list[str] = []
    for info in candidates or []:
        if toggled >= 4:
            break
        if info.get("checked"):
            continue
        if is_forbidden_final_action(info.get("text", ""), info):
            continue
        try:
            loc = page.locator('input[type="radio"], [role="tab"]').nth(info["idx"])
            await loc.click(timeout=2500)
            await page.wait_for_timeout(600)
            toggled += 1
            lbl = sanitize_text(info.get("text") or info.get("value") or info.get("name") or f"option-{toggled}", 40)
            toggled_labels.append(lbl)
        except Exception:
            continue

    if toggled > 0:
        steps.append(
            _step(
                "probe_payment_methods",
                "ok",
                f"Safely toggled {toggled} payment method option(s) ({', '.join(toggled_labels)}) to trigger lazy SDKs; no form submitted.",
                page.url,
            )
        )


async def run_safe_cart_probe(
    session: BrowserSession,
    root_url: str,
    candidate_urls: list[tuple[str, str]],
    save_screenshots: bool = False,
    screenshot_dir: Path | None = None,
    timeout: float = 45.0,
    on_event: Callable[[str], None] | None = None,
    js_probe_paths: list[str] | None = None,
    dom_prop_rules: list[dict[str, Any]] | None = None,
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
    category_candidates = [u for u, lbl in candidate_urls if lbl == "category"][:2]
    cart_candidates = [u for u, lbl in candidate_urls if lbl == "cart"][:2]
    checkout_candidates = [u for u, lbl in candidate_urls if lbl == "checkout"][:2]
    parsed_root = urlparse(root_url)
    origin = f"{parsed_root.scheme}://{parsed_root.netloc}"

    if hasattr(session, "reserve_budget"):
        session.reserve_budget(250)

    page = await session.context.new_page()
    network_log: list[dict[str, Any]] = []
    payment_config_hits: list[dict[str, str]] = []
    ws_log: list[str] = []
    detected_checkout_data: dict[str, Any] = {}
    attach_network_listeners(page, network_log, max_entries=250)
    attach_payment_config_sniffer(page, payment_config_hits, detected_checkout_data)
    attach_websocket_listener(page, ws_log, network_log)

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
        # Step 1: Locate product page (try root first, then discovered product URLs,
        # and also detect direct payment/donation forms).
        to_try = [root_url, *product_candidates]
        found_btn_handle = None
        chosen_product_url: str | None = None
        direct_pay_detected = False

        async def _try_find_atc(target_url: str, is_root: bool = False) -> bool:
            nonlocal found_btn_handle, chosen_product_url, last_status, last_headers, direct_pay_detected
            try:
                await validate_url(target_url, cache=session.dns_cache)
            except SSRFError:
                return False
            if time.monotonic() > deadline:
                steps.append(_step("find_product", "warning", "Cart probe time budget reached.", target_url))
                return False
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
                return False

            if is_root and await _detect_direct_payment_form(page):
                direct_pay_detected = True

            # Skip out-of-stock products.
            try:
                page_text = (await page.evaluate("() => (document.body?.innerText || '').slice(0, 4000)")).lower()
                if any(k in page_text for k in ("out of stock", "hết hàng", "sold out", "tạm hết")):
                    steps.append(_step("find_product", "warning", f"Product appears out of stock: {target_url}", page.url))
                    return False
            except Exception:
                pass

            btn_info = await page.evaluate(_btn_collector_js)
            for info in btn_info:
                if is_add_to_cart_candidate(info.get("text", ""), info):
                    found_btn_handle = info
                    chosen_product_url = page.url
                    return True
            return False

        for idx_t, target_url in enumerate(to_try):
            if await _try_find_atc(target_url, is_root=(idx_t == 0)):
                break

        # Step 1b: Up to 2-hop Category -> Sub-category -> Product drill-down
        if not found_btn_handle and not direct_pay_detected and category_candidates and time.monotonic() < deadline:
            visited_drill: set[str] = {root_url.rstrip("/")}
            for cat_url in category_candidates:
                if time.monotonic() >= deadline or found_btn_handle:
                    break
                if cat_url.rstrip("/") in visited_drill:
                    continue
                visited_drill.add(cat_url.rstrip("/"))
                try:
                    await validate_url(cat_url, cache=session.dns_cache)
                    _resp = await page.goto(cat_url, wait_until="domcontentloaded", timeout=_remaining_ms())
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
                    steps.append(_step("drill_category", "warning", f"Could not load category {cat_url}: {exc}", cat_url))
                    continue

                drilled_products = await _extract_product_links_from_category(page, root_url, max_links=3)
                if drilled_products:
                    steps.append(
                        _step(
                            "drill_category",
                            "ok",
                            f"Drilled into category {cat_url} -> found {len(drilled_products)} candidate product link(s)",
                            cat_url,
                        )
                    )
                    emit(f"Cart probe: drilled category {cat_url} -> trying {len(drilled_products)} product(s)")
                    for p_url in drilled_products:
                        if time.monotonic() >= deadline or found_btn_handle:
                            break
                        if p_url.rstrip("/") in visited_drill:
                            continue
                        visited_drill.add(p_url.rstrip("/"))
                        if await _try_find_atc(p_url, is_root=False):
                            break
                        # Hop 2: if this candidate still has product cards (sub-category), try up to 2 leaf links
                        if time.monotonic() < deadline:
                            hop2_links = [
                                u for u in await _extract_product_links_from_category(page, root_url, max_links=2)
                                if u.rstrip("/") not in visited_drill
                            ]
                            for h2_url in hop2_links:
                                if time.monotonic() >= deadline or found_btn_handle:
                                    break
                                visited_drill.add(h2_url.rstrip("/"))
                                if await _try_find_atc(h2_url, is_root=False):
                                    steps.append(
                                        _step("drill_category_hop2", "ok", f"Reached leaf product via hop 2: {h2_url}", h2_url)
                                    )
                                    break
                else:
                    steps.append(
                        _step("drill_category", "warning", f"No product links found on category page {cat_url}", cat_url)
                    )

        # Step 1c: Direct payment/donation form fallback (no cart required!)
        if (not found_btn_handle or not chosen_product_url) and direct_pay_detected:
            if page.url.rstrip("/") != root_url.rstrip("/"):
                try:
                    await validate_url(root_url, cache=session.dns_cache)
                    _resp = await page.goto(root_url, wait_until="domcontentloaded", timeout=_remaining_ms())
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
                except Exception:
                    pass
            await _safely_probe_payment_method_tabs(page, steps)
            pay_snap = await extract_page_snapshot(
                page,
                network_log=network_log,
                main_response_headers=last_headers,
                main_status=last_status,
                requested_url=root_url,
                tier=4,
                js_probe_paths=js_probe_paths,
                dom_prop_rules=dom_prop_rules,
                payment_config_hits=payment_config_hits,
            )
            pay_snap["label"] = "checkout"
            captured_pages.append(pay_snap)
            result["status"] = "checkout_reached"
            result["checkout_url"] = root_url
            result["hard_stop_triggered"] = True
            result["reason"] = (
                "Detected direct payment/donation form on page; inspected payment methods without submitting (Hard Stop enforced)."
            )
            steps.append(_step("hard_stop", "ok", result["reason"], root_url))
            emit(f"Cart probe: inspected direct payment form on {root_url} (Hard Stop enforced)")
            if save_screenshots and screenshot_dir is not None:
                shot = await capture_screenshot(page, screenshot_dir, "cart_probe_checkout.jpg", "Direct Payment Form (Hard Stop)", page.url)
                if shot:
                    screenshots.append(shot)
            return _finish()

        # Step 1d: Subscription / Free Trial / Plans CTA fallback (e.g. SaaS/streaming sites)
        if not found_btn_handle and not direct_pay_detected and time.monotonic() < deadline:
            trial_targets: list[str] = [
                u for u, lbl in candidate_urls if lbl in {"checkout", "pricing"}
            ][:2]
            # Also look for safe CTA links on root page
            if len(trial_targets) < 2:
                try:
                    await validate_url(root_url, cache=session.dns_cache)
                    if page.url.rstrip("/") != root_url.rstrip("/"):
                        await page.goto(root_url, wait_until="domcontentloaded", timeout=_remaining_ms())
                    cta_links = await page.evaluate("""
                        () => {
                          const re = /(start\\s+free\\s+trial|subscribe|choose\\s+plan|see\\s+plans|get\\s+started|join\\s+now|đăng\\s*ký\\s*dùng\\s*thử|chọn\\s*gói)/i;
                          const out = [];
                          for (const a of Array.from(document.querySelectorAll('a[href]')).slice(0, 200)) {
                            const txt = (a.innerText || a.textContent || '').trim();
                            if (txt && re.test(txt) && /^https?:\\/\\//i.test(a.href)) {
                              out.push({ text: txt.slice(0, 60), href: a.href });
                            }
                            if (out.length >= 4) break;
                          }
                          return out;
                        }
                    """)
                    root_host = (parsed_root.hostname or "").lower().removeprefix("www.")
                    for item in cta_links or []:
                        href = str(item.get("href") or "")
                        txt = str(item.get("text") or "")
                        if is_forbidden_final_action(txt, {"href": href}, href):
                            continue
                        h = (urlparse(href).hostname or "").lower().removeprefix("www.")
                        if h != root_host or href in trial_targets:
                            continue
                        trial_targets.append(href)
                        if len(trial_targets) >= 2:
                            break
                except Exception:
                    pass

            for sub_url in trial_targets[:2]:
                if time.monotonic() >= deadline:
                    break
                try:
                    await validate_url(sub_url, cache=session.dns_cache)
                    _resp = await page.goto(sub_url, wait_until="domcontentloaded", timeout=_remaining_ms())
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
                    steps.append(_step("subscription_probe", "warning", f"Could not load {sub_url}: {exc}", sub_url))
                    continue

                has_pay_form = await _detect_direct_payment_form(page)
                if has_pay_form:
                    await _safely_probe_payment_method_tabs(page, steps)
                sub_snap = await extract_page_snapshot(
                    page,
                    network_log=network_log,
                    main_response_headers=last_headers,
                    main_status=last_status,
                    requested_url=sub_url,
                    tier=4,
                    js_probe_paths=js_probe_paths,
                    dom_prop_rules=dom_prop_rules,
                    payment_config_hits=payment_config_hits,
                )
                sub_snap["label"] = "checkout" if has_pay_form else "subscription"
                captured_pages.append(sub_snap)
                if has_pay_form:
                    result["status"] = "checkout_reached"
                    result["checkout_url"] = page.url
                    result["hard_stop_triggered"] = True
                    result["reason"] = (
                        f"Reached subscription/trial payment step ({page.url}) and captured signals (Hard Stop enforced)."
                    )
                    steps.append(_step("hard_stop", "ok", result["reason"], page.url))
                    if save_screenshots and screenshot_dir is not None:
                        shot = await capture_screenshot(page, screenshot_dir, "cart_probe_checkout.jpg", "Subscription Step (Hard Stop)", page.url)
                        if shot:
                            screenshots.append(shot)
                    return _finish()
                steps.append(_step("subscription_probe", "ok", f"Inspected plan/trial page {page.url} (no direct payment form yet)", page.url))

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
            js_probe_paths=js_probe_paths,
            dom_prop_rules=dom_prop_rules,
            payment_config_hits=payment_config_hits,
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
        is_login_wall = any(k in low_url for k in ("/login", "/signin", "/account/login", "/dang-nhap"))
        if not external_redirect and not is_login_wall:
            await _safely_probe_payment_method_tabs(page, steps)

        checkout_snap = await extract_page_snapshot(
            page,
            network_log=network_log,
            main_response_headers=last_headers,
            main_status=last_status,
            requested_url=checkout_target,
            tier=4,
            js_probe_paths=js_probe_paths,
            dom_prop_rules=dom_prop_rules,
            payment_config_hits=payment_config_hits,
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
        elif is_login_wall:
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
                js_probe_paths=js_probe_paths,
                dom_prop_rules=dom_prop_rules,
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
