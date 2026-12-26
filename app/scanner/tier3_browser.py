from __future__ import annotations

import asyncio
import importlib.util
import json
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.security import SSRFError, sanitize_text, validate_url

# Safe, read-only probe of well-known window.* technology globals.
JS_GLOBALS_PROBE = """
() => {
  const paths = [
    'React.version', '__REACT_DEVTOOLS_GLOBAL_HOOK__', '__NEXT_DATA__', 'next.version',
    'Vue.version', '__VUE__', '__NUXT__', '$nuxt', 'ng.probe', 'getAllAngularRootElements',
    '__svelte', '__sveltekit', '__remixContext', '__remixRouteModules',
    'jQuery.fn.jquery', 'Alpine.version', 'htmx.version', 'bootstrap.Modal',
    'webpackJsonp', 'webpackChunk',
    'Shopify.theme', 'Shopify.shop', 'Haravan', 'Haravan.shop', 'Bizweb', 'Sapo',
    'wc_add_to_cart_params', 'woocommerce_params', 'Mage', 'prestashop',
    'Drupal.settings', 'drupalSettings', 'Joomla', 'Webflow', 'wixBiSession',
    'Static.SQUARESPACE_CONTEXT',
    'Stripe', 'paypal.Buttons', 'paypal.FUNDING', 'braintree', 'AdyenCheckout',
    'Square.payments', 'Klarna', 'Afterpay', 'Accept.dispatchData', 'Frames',
    'Paddle', 'LemonSqueezy', 'createLemonSqueezy', 'ApplePaySession',
    'google.payments.api', 'Razorpay', 'PayOSCheckout',
    'CollectJS', 'Vantiv', 'eProtect', 'Worldpay', 'CyberSource', 'CardConnect',
    'Clover', 'Heartland', 'GlobalPayments', 'ConvergeEmbeddedPayment', 'Nuvei',
    'SafeCharge', 'Paysafe', 'recurly', 'Chargebee', 'fastspring', 'TwoCoInlineCart',
    'Mollie', 'MercadoPago', 'Xendit', 'snap.pay', 'Omise', 'OmiseCard', 'affirm',
    'Sezzle', 'quadpay', 'amazon.Pay', 'GoCardless', 'FlywirePayment', 'Donorbox',
    'Blackbaud', 'StaxJs', 'FattJs',
    '__next_f', '__NUXT_DATA__', 'Cardinal', '_sift', 'ftr__startScriptLoad',
    'RISKX', 'SIGNIFYD_GLOBAL', 'ka.ClientSDK', 'Pusher', 'Ably', 'io.Socket',
    'OneSignal', 'braze',
    'turnstile', 'grecaptcha.render', 'grecaptcha.execute', 'grecaptcha.enterprise',
    'hcaptcha', 'initGeetest', 'initGeetest4', 'ArkoseEnforcement',
    'friendlyChallenge', 'altcha', 'ddjskey', 'DataDome', '_pxAppId', 'KPSDK',
    'FingerprintJS', 'Fingerprint',
    'gtag', 'ga', 'google_tag_manager', 'dataLayer', 'fbq', 'ttq', 'hj',
    '_hjSettings', 'clarity', 'Sentry', '__SENTRY__', 'DD_RUM', 'DD_LOGS',
    'posthog', 'mixpanel', 'analytics.identify', 'Intercom', 'intercomSettings',
    '$crisp', 'CRISP_WEBSITE_ID', 'zE', 'zESettings', 'Tawk_API', 'LiveChatWidget',
    '_learnq', 'klaviyo'
  ];
  const out = {};
  for (const path of paths) {
    try {
      const parts = path.split('.');
      let cur = window;
      let ok = true;
      for (const p of parts) {
        if (cur === null || cur === undefined || !(p in cur)) { ok = false; break; }
        cur = cur[p];
      }
      if (!ok || cur === undefined || cur === null) continue;
      if (typeof cur === 'string' || typeof cur === 'number' || typeof cur === 'boolean') {
        out[path] = String(cur).slice(0, 80);
      } else {
        out[path] = true;
      }
    } catch (_) {}
  }
  return out;
}
"""

JS_DYNAMIC_PATHS_PROBE = """
(paths) => {
  const out = {};
  for (const path of paths) {
    try {
      const parts = path.split('.');
      let cur = window;
      let ok = true;
      for (const p of parts) {
        if (cur === null || cur === undefined || !(p in Object(cur))) { ok = false; break; }
        cur = cur[p];
      }
      if (!ok || cur === undefined || cur === null) continue;
      if (typeof cur === 'string' || typeof cur === 'number' || typeof cur === 'boolean') {
        const s = String(cur).slice(0, 80);
        if (s !== 'false' && s !== '') out[path] = s;
      } else {
        out[path] = true;
      }
    } catch (_) {}
  }
  return out;
}
"""

DOM_PROPERTIES_PROBE = """
(rules) => {
  const out = {};
  for (const r of rules) {
    try {
      const els = document.querySelectorAll(r.selector);
      if (!els || els.length === 0) continue;
      const hits = {};
      for (let i = 0; i < Math.min(els.length, 20); i++) {
        const el = els[i];
        for (const prop of r.props) {
          try {
            if (prop in el && el[prop] !== undefined && el[prop] !== null) {
              const v = el[prop];
              hits[prop] = (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean')
                ? String(v).slice(0, 80)
                : true;
            }
          } catch (_) {}
        }
      }
      if (Object.keys(hits).length > 0) out[r.selector] = hits;
    } catch (_) {}
  }
  return out;
}
"""

DOM_EXTRACT_SCRIPT = """
() => {
  const meta = {};
  document.querySelectorAll('meta').forEach((m, i) => {
    if (i > 250) return;
    const k = (m.getAttribute('name') || m.getAttribute('property') || m.getAttribute('http-equiv') || '').trim().toLowerCase();
    const v = m.getAttribute('content');
    if (k && v) meta[k] = String(v).slice(0, 400);
  });
  const scriptSrcs = [];
  const inlineScripts = [];
  document.querySelectorAll('script').forEach((s) => {
    if (s.src) {
      if (scriptSrcs.length < 300) scriptSrcs.push(s.src);
    } else if (inlineScripts.length < 25 && s.textContent) {
      const t = s.textContent.trim();
      if (t) inlineScripts.push(t.slice(0, 6000));
    }
  });
  const stylesheets = [];
  document.querySelectorAll('link[rel*="stylesheet"]').forEach((l) => {
    if (l.href && stylesheets.length < 150) stylesheets.push(l.href);
  });
  const iframes = [];
  document.querySelectorAll('iframe').forEach((f) => {
    const src = f.getAttribute('src') || f.getAttribute('data-src') || '';
    if (src && !src.startsWith('about:') && iframes.length < 100) iframes.push(f.src || src);
  });
  const links = [];
  const seen = new Set();
  document.querySelectorAll('a[href]').forEach((a) => {
    if (links.length >= 400) return;
    const href = a.href;
    if (href && /^https?:\\/\\//i.test(href) && !seen.has(href)) {
      seen.add(href);
      links.push(href);
    }
  });
  // Read accessible open Shadow DOM (recursive, bounded depth) for iframes/scripts.
  const shadowIframes = [];
  const shadowScripts = [];
  function walkShadow(root, depth) {
    if (!root || depth > 3) return;
    root.querySelectorAll('iframe').forEach((f) => {
      if (f.src && shadowIframes.length < 25) shadowIframes.push(f.src);
    });
    root.querySelectorAll('script[src]').forEach((s) => {
      if (s.src && shadowScripts.length < 50) shadowScripts.push(s.src);
    });
    root.querySelectorAll('*').forEach((el) => {
      if (el.shadowRoot) walkShadow(el.shadowRoot, depth + 1);
    });
  }
  walkShadow(document, 0);

  // Compact element records for DOM-selector rule matching (bounded).
  const domElements = [];
  document.querySelectorAll('*').forEach((el) => {
    if (domElements.length >= 800) return;
    const attrs = {};
    for (const a of Array.from(el.attributes || []).slice(0, 12)) {
      attrs[a.name.toLowerCase()] = String(a.value).slice(0, 160);
    }
    domElements.push({
      tag: el.tagName.toLowerCase(),
      id: el.id || '',
      class: (typeof el.className === 'string' ? el.className : ''),
      attrs,
      text: (el.children.length === 0 ? (el.textContent || '') : '').trim().slice(0, 160),
    });
  });
  // Capture safe platform metadata (Next.js / Nuxt / Shopify) for deep insights.
  const platformMeta = {};
  try {
    if (window.Shopify) {
      platformMeta.shopify = {
        shop: window.Shopify.shop ? String(window.Shopify.shop).slice(0, 120) : null,
        theme_name: window.Shopify.theme?.name ? String(window.Shopify.theme.name).slice(0, 120) : null,
        theme_id: window.Shopify.theme?.id ? String(window.Shopify.theme.id).slice(0, 40) : null,
        currency: window.Shopify.currency?.active ? String(window.Shopify.currency.active).slice(0, 12) : null,
      };
    }
  } catch (_) {}
  try {
    if (window.__NEXT_DATA__) {
      const nd = window.__NEXT_DATA__;
      platformMeta.nextjs = {
        has_next_data: true,
        build_id: nd.buildId ? String(nd.buildId).slice(0, 80) : null,
        locale: nd.locale ? String(nd.locale).slice(0, 20) : null,
        locales: Array.isArray(nd.locales) ? nd.locales.slice(0, 20).map(String) : [],
        next_export: Boolean(nd.nextExport),
      };
    }
  } catch (_) {}
  try {
    if (Array.isArray(window.__next_f)) {
      platformMeta.nextjs = { ...(platformMeta.nextjs || {}), has_next_f: true };
    }
  } catch (_) {}
  try {
    if (window.__NUXT__) {
      platformMeta.nuxt = { detected: true };
    }
    if (window.__NUXT_DATA__ || document.getElementById('__NUXT_DATA__')) {
      platformMeta.nuxt = { detected: true, version_hint: '3' };
    }
  } catch (_) {}
  try {
    const islands = [];
    document.querySelectorAll('astro-island[component-url]').forEach((el) => {
      if (islands.length >= 10) return;
      const cu = el.getAttribute('component-url') || '';
      const ru = el.getAttribute('renderer-url') || '';
      if (cu || ru) islands.push({ component_url: cu.slice(0, 160), renderer_url: ru.slice(0, 160) });
    });
    if (islands.length > 0) platformMeta.astro_islands = islands;
  } catch (_) {}
  // Non-PII runtime checkout payment method KEYS only (never store customer/card/token values!)
  try {
    if (window.checkoutConfig && window.checkoutConfig.payment && typeof window.checkoutConfig.payment === 'object') {
      platformMeta.magento_payment_methods = Object.keys(window.checkoutConfig.payment).slice(0, 20);
    }
  } catch (_) {}
  try {
    if (window.wcSettings && window.wcSettings.paymentMethodData && typeof window.wcSettings.paymentMethodData === 'object') {
      platformMeta.woocommerce_payment_methods = Object.keys(window.wcSettings.paymentMethodData).slice(0, 20);
    }
  } catch (_) {}

  // JSON-LD @type extraction (bounded, zero PII)
  const jsonLdTypes = [];
  const seenLd = new Set();
  function collectLdType(node) {
    if (!node || typeof node !== 'object' || jsonLdTypes.length >= 20) return;
    if (Array.isArray(node)) { node.slice(0, 20).forEach(collectLdType); return; }
    const t = node['@type'];
    if (typeof t === 'string' && !seenLd.has(t)) { seenLd.add(t); jsonLdTypes.push(t.slice(0, 60)); }
    else if (Array.isArray(t)) {
      t.forEach((x) => { if (typeof x === 'string' && !seenLd.has(x) && jsonLdTypes.length < 20) { seenLd.add(x); jsonLdTypes.push(x.slice(0, 60)); } });
    }
    if (Array.isArray(node['@graph'])) node['@graph'].slice(0, 20).forEach(collectLdType);
  }
  document.querySelectorAll('script[type="application/ld+json"]').forEach((s, idx) => {
    if (idx >= 10 || !s.textContent) return;
    try { collectLdType(JSON.parse(s.textContent)); } catch (_) {}
  });

  // CSS Custom Property prefixes from readable same-origin stylesheets & inline styles
  const cssVarTargets = ['--tw-', '--bs-', '--chakra-', '--mantine-', '--ant-', '--mui-', '--radix-'];
  const cssVarFound = new Set();
  try {
    const rootStyleTxt = (document.documentElement && document.documentElement.getAttribute('style')) || '';
    for (const p of cssVarTargets) { if (rootStyleTxt.includes(p)) cssVarFound.add(p); }
    const sheets = Array.from(document.styleSheets || []).slice(0, 20);
    for (const sh of sheets) {
      if (cssVarFound.size >= cssVarTargets.length) break;
      try {
        const rules = Array.from(sh.cssRules || []).slice(0, 40);
        for (const r of rules) {
          const txt = r.cssText || '';
          for (const p of cssVarTargets) {
            if (!cssVarFound.has(p) && txt.includes(p)) cssVarFound.add(p);
          }
          if (cssVarFound.size >= cssVarTargets.length) break;
        }
      } catch (_) {}
    }
  } catch (_) {}

  // Safe, non-PII payment form / link / badge extraction for direct pay & donation pages.
  const paymentForms = { forms: [], payLinks: [], badges: [] };
  const payFieldHint = /pay|method|gateway|provider|processor|type|channel|card|wallet/i;
  const payLinkHint = /(\\/pay|\\/checkout|\\/donate|stripe|paypal|square|clover|authorize|vnpay|momo|zalopay|onepay|converge|cardconnect|worldpay|donorbox|givebutter|charityengine|quickbooks|fastspring|paddle|lemonsqueezy|gocardless|flywire|mollie|xendit|midtrans)/i;
  const payBadgeHint = /(stripe|paypal|braintree|adyen|square|clover|authorize|cardconnect|cardpointe|worldpay|vantiv|fiserv|firstdata|cybersource|elavon|converge|heartland|globalpayments|nmi|stax|nuvei|paysafe|affirm|klarna|afterpay|sezzle|zip|quadpay|amazon\\s*pay|apple\\s*pay|google\\s*pay|venmo|cash\\s*app|razorpay|vnpay|momo|zalopay|onepay|payos|sepay|alepay|baokim|nganluong|9pay|fundiin|shopeepay|kredivo|payoo|vtcpay|xendit|midtrans|omise|2c2p|mollie|mercadopago|payu|gocardless|flywire|charityengine|donorbox|givebutter|blackbaud|quickbooks|visa|mastercard|amex|discover)/i;

  function findLabelText(el) {
    try {
      if (el.id) {
        const escaped = (typeof CSS !== 'undefined' && CSS.escape) ? CSS.escape(el.id) : el.id;
        const lbl = document.querySelector(`label[for="${escaped}"]`);
        if (lbl && lbl.textContent) return lbl.textContent.trim().slice(0, 80);
      }
      const parentLbl = el.closest('label');
      if (parentLbl && parentLbl.textContent) return parentLbl.textContent.trim().slice(0, 80);
    } catch (_) {}
    return '';
  }

  document.querySelectorAll('form').forEach((f) => {
    if (paymentForms.forms.length >= 15) return;
    const fields = [];
    f.querySelectorAll('input, select').forEach((el) => {
      if (fields.length >= 30) return;
      const tag = el.tagName.toLowerCase();
      const type = (el.getAttribute('type') || '').toLowerCase();
      const name = (el.getAttribute('name') || '').slice(0, 80);
      const id = (el.getAttribute('id') || '').slice(0, 80);
      const label = findLabelText(el);
      if (tag === 'select') {
        const isPaySel = payFieldHint.test(name + ' ' + id + ' ' + label);
        const options = [];
        if (isPaySel) {
          Array.from(el.options || []).slice(0, 20).forEach((opt) => {
            options.push({
              value: String(opt.value || '').slice(0, 60),
              label: String(opt.text || '').trim().slice(0, 60),
            });
          });
        }
        fields.push({ tag: 'select', type: 'select', name, id, value: '', label, options });
      } else {
        // NEVER read secret/token/text/email/tel/password/hidden values!
        // Only keep value for radio/checkbox when name/id/label suggests a payment selector.
        let safeVal = '';
        if ((type === 'radio' || type === 'checkbox') && payFieldHint.test(name + ' ' + id + ' ' + label)) {
          safeVal = String(el.getAttribute('value') || '').slice(0, 60);
        }
        fields.push({ tag: 'input', type, name, id, value: safeVal, label });
      }
    });
    paymentForms.forms.push({
      action: String(f.action || f.getAttribute('action') || '').slice(0, 240),
      id: String(f.id || '').slice(0, 80),
      class: String(typeof f.className === 'string' ? f.className : '').slice(0, 120),
      method: String(f.method || f.getAttribute('method') || 'get').toLowerCase(),
      fields,
    });
  });

  const seenPayLinks = new Set();
  document.querySelectorAll('a[href]').forEach((a) => {
    if (paymentForms.payLinks.length >= 30) return;
    const href = String(a.href || '');
    if (!href || !/^https?:\\/\\//i.test(href) || seenPayLinks.has(href)) return;
    if (payLinkHint.test(href)) {
      seenPayLinks.add(href);
      paymentForms.payLinks.push(href.slice(0, 240));
    }
  });

  const seenBadges = new Set();
  document.querySelectorAll('form, footer, [class*="pay" i], [class*="checkout" i], [class*="cart" i], [class*="donate" i], [class*="footer" i]').forEach((scope) => {
    if (paymentForms.badges.length >= 30) return;
    scope.querySelectorAll('img').forEach((img) => {
      if (paymentForms.badges.length >= 30) return;
      const alt = String(img.getAttribute('alt') || '').trim().slice(0, 80);
      const rawSrc = String(img.getAttribute('src') || '');
      const srcTail = rawSrc.split('/').pop()?.split('?')[0]?.slice(0, 80) || '';
      if (payBadgeHint.test(alt + ' ' + srcTail)) {
        const key = `${alt.toLowerCase()}|${srcTail.toLowerCase()}`;
        if (!seenBadges.has(key)) {
          seenBadges.add(key);
          paymentForms.badges.push({ alt, src: srcTail, aria_label: '' });
        }
      }
    });
    scope.querySelectorAll('svg').forEach((svg) => {
      if (paymentForms.badges.length >= 30) return;
      const aria = String(svg.getAttribute('aria-label') || '').trim().slice(0, 80);
      const titleEl = svg.querySelector('title');
      const titleTxt = titleEl && titleEl.textContent ? titleEl.textContent.trim().slice(0, 80) : '';
      const combined = aria || titleTxt;
      if (combined && payBadgeHint.test(combined)) {
        const key = `svg|${combined.toLowerCase()}`;
        if (!seenBadges.has(key)) {
          seenBadges.add(key);
          paymentForms.badges.push({ alt: '', src: '', aria_label: combined });
        }
      }
    });
  });

  return {
    title: (document.title || '').slice(0, 300),
    meta,
    scriptSrcs: Array.from(new Set([...scriptSrcs, ...shadowScripts])),
    inlineScripts,
    stylesheets,
    iframes: Array.from(new Set([...iframes, ...shadowIframes])),
    links,
    domElements,
    platformMeta,
    paymentForms,
    jsonLdTypes,
    cssVarPrefixes: Array.from(cssVarFound),
    html: (document.documentElement ? document.documentElement.outerHTML : '').slice(0, 350000),
  };
}
"""


_PW_STATUS_CACHE: tuple[float, dict[str, Any]] | None = None
_PW_STATUS_TTL = 60.0


def check_playwright_status(force_refresh: bool = False) -> dict[str, Any]:
    global _PW_STATUS_CACHE
    now = time.monotonic()
    if not force_refresh and _PW_STATUS_CACHE is not None and (now - _PW_STATUS_CACHE[0]) < _PW_STATUS_TTL:
        return _PW_STATUS_CACHE[1]

    spec = importlib.util.find_spec("playwright")
    if spec is None:
        status = {"installed": False, "chromium_available": False, "detail": "playwright package not installed"}
        _PW_STATUS_CACHE = (now, status)
        return status
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            exe = p.chromium.executable_path
            exists = bool(exe and Path(exe).exists())
            status = {
                "installed": True,
                "chromium_available": exists,
                "executable_path": exe if exists else None,
                "detail": "ready" if exists else "Chromium binary missing — run `playwright install chromium`",
            }
    except Exception as exc:
        status = {"installed": True, "chromium_available": False, "detail": str(exc)[:200]}
    _PW_STATUS_CACHE = (now, status)
    return status


def check_camoufox_status() -> dict[str, Any]:
    """Report Camoufox availability without launching a browser.

    Camoufox (Firefox-based stealth) is optional: the package and its binary
    (`camoufox fetch`) must both be present. On platforms/builds where the
    binary is unavailable (notably some ARM64 images) the scanner falls back
    to Playwright Chromium with reduced-automation flags.
    """
    import platform

    installed = importlib.util.find_spec("camoufox") is not None
    mach = platform.machine().lower()
    binary_ok = False
    detail = ""
    if installed:
        try:
            from camoufox.pkgman import camoufox_path  # type: ignore

            p = camoufox_path()
            binary_ok = bool(p and Path(str(p)).exists())
        except Exception:
            binary_ok = False
        detail = (
            "Camoufox package and binary are installed; stealth mode will use Camoufox."
            if binary_ok
            else "Camoufox package installed but binary missing — run `camoufox fetch` "
            "(or use Playwright stealth fallback)."
        )
    else:
        detail = (
            "Camoufox not installed (optional). Stealth mode falls back to Playwright "
            "Chromium with reduced-automation flags. Install with "
            "`pip install camoufox && camoufox fetch` if needed."
        )
    return {
        "installed": installed,
        "available": bool(installed and binary_ok),
        "binary_available": binary_ok,
        "bypass_enabled": bool(installed and binary_ok),
        "architecture": platform.machine(),
        "arm64": mach in {"arm64", "aarch64"},
        "detail": detail,
    }


def detect_challenges(
    status_code: int | None,
    headers: dict[str, str] | None,
    cookies: list[dict[str, Any]] | None,
    html: str,
    title: str | None,
    network_urls: list[str],
    iframe_urls: list[str],
) -> list[str]:
    """Pure, testable detector for WAF / anti-bot challenges and CAPTCHAs."""
    detected: list[str] = []
    h = {k.lower(): str(v).lower() for k, v in (headers or {}).items()}
    cookie_names = {str(c.get("name") or "").lower() for c in (cookies or [])}
    html_low = (html or "").lower()
    title_low = (title or "").lower()
    all_urls = " ".join([*(network_urls or []), *(iframe_urls or [])]).lower()

    def add(label: str) -> None:
        if label not in detected:
            detected.append(label)

    # Cloudflare JS Challenge / Under Attack Mode
    if (
        h.get("cf-mitigated") == "challenge"
        or "just a moment..." in title_low
        or "attention required! | cloudflare" in title_low
        or "/cdn-cgi/challenge-platform/" in html_low
        or "cf_chl_opt" in html_low
        or "checking your browser before accessing" in html_low
    ):
        add("Cloudflare JS Challenge")

    # Cloudflare Turnstile
    if (
        "challenges.cloudflare.com/turnstile" in all_urls
        or "cf-turnstile" in html_low
        or "challenges.cloudflare.com" in html_low
    ):
        add("Cloudflare Turnstile")

    # DataDome (active challenge only — passive cookies on HTTP 200 are reported via Tier 5 rules)
    if (
        "captcha-delivery.com" in all_urls
        or "captcha-delivery.com" in html_low
        or (status_code in {403, 429} and ("x-datadome" in h or "datadome" in cookie_names))
    ):
        add("DataDome")

    # Akamai Bot Manager (active challenge only — _abck/bm_sz on HTTP 200 are passive sensor cookies)
    if (
        "_sec/verify" in html_low
        or "/_sec/cp_challenge" in all_urls
        or ("access denied" in title_low and ("akamai" in h.get("server", "") or "_abck" in cookie_names))
        or (
            status_code in {403, 429, 503}
            and ("akamai" in h.get("server", "") or "_abck" in cookie_names or "bm_sz" in cookie_names)
        )
    ):
        add("Akamai Bot Manager")

    # PerimeterX / HUMAN (active challenge only)
    if (
        "press & hold" in html_low
        or "captcha.px-cdn.net" in all_urls
        or (
            status_code in {403, 429}
            and (
                any(c.startswith("_px") for c in cookie_names)
                or "perimeterx.net" in all_urls
                or "px-cloud.net" in all_urls
            )
        )
    ):
        add("PerimeterX / HUMAN")

    # Imperva / Incapsula (active challenge only)
    if (
        "/_incapsula_resource" in html_low
        or (
            status_code in {403, 429}
            and ("x-iinfo" in h or any(c.startswith(("visid_incap_", "incap_ses_")) for c in cookie_names))
        )
    ):
        add("Imperva / Incapsula")

    # Sucuri
    if (
        "sucuri website firewall" in html_low
        or ("x-sucuri-id" in h and status_code in {403, 503})
        or (status_code in {403, 503} and "sucuri_cloudproxy_uuid_" in cookie_names)
    ):
        add("Sucuri WAF")

    # AWS WAF (active challenge/block only)
    if (
        h.get("x-amzn-waf-action") in {"challenge", "captcha", "block"}
        or "token.awswaf.com" in all_urls
        or "awswaf.com/challenge" in html_low
        or (status_code in {403, 405, 429} and "aws-waf-token" in cookie_names)
    ):
        add("AWS WAF")

    # Kasada
    if "x-kpsdk-ct" in h or "x-kpsdk-cd" in h or "149e9513-01fa-4fb0-aad4-566afd725d1b" in all_urls:
        add("Kasada")

    # GeeTest
    if "geetest.com" in all_urls or "geevisit.com" in all_urls or "initgeetest" in html_low:
        add("GeeTest")

    # Google reCAPTCHA
    if "google.com/recaptcha" in all_urls or "recaptcha.net/recaptcha" in all_urls or "g-recaptcha" in html_low:
        add("Google reCAPTCHA")

    # hCaptcha
    if "hcaptcha.com" in all_urls or "class=\"h-captcha\"" in html_low:
        add("hCaptcha")

    # Arkose Labs / FunCaptcha
    if "arkoselabs.com" in all_urls or "funcaptcha.com" in all_urls:
        add("Arkose Labs / FunCaptcha")

    # Friendly Captcha / Altcha
    if "friendlycaptcha.com" in all_urls or "frc-captcha" in html_low:
        add("Friendly Captcha")
    if "altcha-widget" in html_low:
        add("Altcha")

    return detected


def is_hard_block_page(status_code: int | None, challenges: list[str], html: str) -> bool:
    if not challenges:
        return status_code in {403, 429, 503} and len(html or "") < 4000
    block_keywords = (
        "cloudflare js challenge", "datadome", "akamai bot manager",
        "perimeterx / human", "imperva / incapsula", "sucuri waf", "aws waf", "kasada",
    )
    has_waf_challenge = any(c.lower() in block_keywords for c in challenges)
    if has_waf_challenge and (status_code in {403, 429, 503} or len(html or "") < 12_000):
        return True
    return False


def should_abort_for_budget(resource_type: str, request_count: int, max_requests: int) -> bool:
    """Never abort document or sub_frame navigations due to the subresource request cap."""
    if resource_type in {"document", "sub_frame"}:
        return False
    return request_count >= max_requests


class BrowserSession:
    """Managed Playwright Chromium headless session with SSRF route guard & clean teardown."""

    def __init__(
        self,
        proxy_url: str | None = None,
        timeout_ms: int = 30_000,
        max_requests: int = 300,
        dns_cache: dict[str, list[str]] | None = None,
        use_stealth: bool = False,
        on_fallback: Any = None,
        block_images: bool = True,
    ):
        self.proxy_url = proxy_url
        self.timeout_ms = timeout_ms
        self.max_requests = max_requests
        self.dns_cache = dns_cache if dns_cache is not None else {}
        self.use_stealth = use_stealth
        self.on_fallback = on_fallback
        self.block_images = block_images
        self.engine = "playwright"
        self.request_count = 0
        self._playwright = None
        self._camoufox_cm = None
        self.browser = None
        self.context = None

    def reserve_budget(self, extra: int = 250) -> None:
        self.max_requests = max(self.max_requests, self.request_count + max(0, extra))

    async def __aenter__(self) -> "BrowserSession":
        # Prefer Camoufox when stealth is requested and it is usable here;
        # otherwise fall back to Playwright with reduced-automation flags
        # (important on ARM64 builds where the Camoufox binary may be absent).
        if self.use_stealth:
            cam = check_camoufox_status()
            if cam.get("available"):
                try:
                    from camoufox.async_api import AsyncCamoufox  # type: ignore

                    self._camoufox_cm = AsyncCamoufox(
                        headless=True,
                        proxy={"server": self.proxy_url} if self.proxy_url else None,
                    )
                    self.browser = await self._camoufox_cm.__aenter__()
                    self.engine = "camoufox"
                except Exception as exc:
                    self._camoufox_cm = None
                    self.browser = None
                    if self.on_fallback:
                        self.on_fallback(
                            f"Camoufox launch failed ({exc}); falling back to Playwright stealth."
                        )
            elif self.on_fallback:
                self.on_fallback(
                    "Camoufox unavailable on this host/architecture; using Playwright "
                    "stealth fallback (reduced automation traces)."
                )

        from playwright.async_api import async_playwright

        if self.browser is None:
            self._playwright = await async_playwright().start()
            args = [
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
            ]
            if self.use_stealth:
                args.append("--disable-blink-features=AutomationControlled")
            launch_kwargs: dict[str, Any] = {"headless": True, "args": args}
            if self.use_stealth:
                launch_kwargs["ignore_default_args"] = ["--enable-automation"]
            if self.proxy_url:
                launch_kwargs["proxy"] = {"server": self.proxy_url}
            self.browser = await self._playwright.chromium.launch(**launch_kwargs)
            self.engine = "playwright-stealth" if self.use_stealth else "playwright"

        context_kwargs: dict[str, Any] = {
            "viewport": {"width": 1366, "height": 860},
            "ignore_https_errors": False,
        }
        if self.use_stealth and self.engine.startswith("playwright"):
            context_kwargs["locale"] = "en-US"
            context_kwargs["user_agent"] = (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            )
        self.context = await self.browser.new_context(**context_kwargs)
        if self.use_stealth and self.engine.startswith("playwright"):
            await self.context.add_init_script(
                "Object.defineProperty(navigator, 'webdriver', { get: () => undefined });"
            )
        self.context.set_default_timeout(self.timeout_ms)

        async def _route_guard(route):
            req = route.request
            rurl = req.url
            rtype = req.resource_type
            # Abort heavy media/font assets to save bandwidth and RAM.
            # Keep images when screenshots are enabled and always allow favicon & tracking pixels.
            if rtype in {"media", "font"}:
                await route.abort()
                return
            if rtype == "image" and self.block_images:
                low_rurl = rurl.lower()
                if not any(tok in low_rurl for tok in ("favicon", "facebook.com/tr", "google-analytics.com", "analytics.google.com")):
                    await route.abort()
                    return
            if should_abort_for_budget(rtype, self.request_count, self.max_requests):
                await route.abort()
                return
            if rurl.startswith(("data:", "blob:", "about:")):
                await route.continue_()
                return
            if not rurl.startswith(("http://", "https://")):
                await route.abort()
                return
            try:
                await validate_url(rurl, cache=self.dns_cache)
            except SSRFError:
                await route.abort()
                return
            self.request_count += 1
            await route.continue_()

        await self.context.route("**/*", _route_guard)
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        try:
            if self.context is not None:
                await asyncio.wait_for(self.context.close(), timeout=5.0)
        except Exception:
            pass
        try:
            if self.browser is not None:
                await asyncio.wait_for(self.browser.close(), timeout=5.0)
        except Exception:
            pass
        try:
            if self._playwright is not None:
                await asyncio.wait_for(self._playwright.stop(), timeout=5.0)
        except Exception:
            pass
        try:
            if self._camoufox_cm is not None:
                await asyncio.wait_for(self._camoufox_cm.__aexit__(exc_type, exc, tb), timeout=5.0)
        except Exception:
            pass


async def capture_screenshot(
    page,
    screenshot_dir: Path,
    filename: str,
    label: str,
    url: str,
) -> dict[str, str] | None:
    try:
        screenshot_dir.mkdir(parents=True, exist_ok=True)
        safe_name = "".join(c for c in filename if c.isalnum() or c in {"-", "_", "."})
        if not safe_name.endswith(".jpg"):
            safe_name += ".jpg"
        dest = screenshot_dir / safe_name
        await page.screenshot(path=str(dest), type="jpeg", quality=60, full_page=False)
        return {"filename": safe_name, "label": label, "url": url}
    except Exception:
        return None


def attach_network_listeners(page, store: list[dict[str, Any]], max_entries: int = 250) -> None:
    req_map: dict[Any, dict[str, Any]] = {}

    def on_request(req) -> None:
        if len(store) >= max_entries:
            return
        entry = {
            "url": sanitize_text(req.url, 320),
            "method": req.method,
            "resource_type": req.resource_type,
            "status": None,
            "mime_type": None,
            "domain": (urlparse(req.url).hostname or "").lower(),
        }
        req_map[req] = entry
        store.append(entry)

    def on_response(resp) -> None:
        entry = req_map.get(resp.request)
        if entry is not None:
            entry["status"] = resp.status
            entry["mime_type"] = sanitize_text(resp.headers.get("content-type", ""), 100) or None
            entry["headers"] = {
                k.lower(): sanitize_text(v, 160)
                for k, v in list(resp.headers.items())[:12]
            }

    def on_failed(req) -> None:
        entry = req_map.get(req)
        if entry is not None:
            entry["status"] = None
            entry["mime_type"] = None
            entry["failed"] = True
            entry["failure"] = sanitize_text(str(getattr(req, "failure", "") or ""), 160)

    page.on("request", on_request)
    page.on("response", on_response)
    page.on("requestfailed", on_failed)


_PAYMENT_CONFIG_URL_RE = re.compile(
    r"/(cart|checkout|payment|order|config|bootstrap|settings|location|merchant|tenant|store|shop|billing|egift|donate|init|session|public|graphql|gateway|method|provider|businessinfo)",
    re.IGNORECASE,
)

_PAYMENT_CONFIG_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Stripe", re.compile(r"(stripepublishablekey|stripe_pk|pk_live_|pk_test_|js\.stripe\.com)", re.IGNORECASE)),
    ("PayPal", re.compile(r"(paypalclientid|paypal_client_id|paypalmerchantid|paypal\.com)", re.IGNORECASE)),
    ("Braintree", re.compile(r"(braintreetoken|braintreemerchant|braintreegateway)", re.IGNORECASE)),
    ("Adyen", re.compile(r"(adyenclientkey|adyenoriginkey|adyenmerchant|adyen\.com|adyenpayments)", re.IGNORECASE)),
    ("Square", re.compile(r"(squareapplicationid|sq0idp-|squareup\.com|squarecdn)", re.IGNORECASE)),
    ("CardConnect / CardPointe", re.compile(r"(cardconnect|cardpointe|hostedpagecardconnect)", re.IGNORECASE)),
    ("Worldpay / Vantiv", re.compile(r"(vantiv|worldpay|eprotect\.vantiv)", re.IGNORECASE)),
    ("Authorize.net", re.compile(r"(authorizenet|accept\.js|authorize\.net)", re.IGNORECASE)),
    ("CyberSource", re.compile(r"(cybersource|microform)", re.IGNORECASE)),
    ("Clover", re.compile(r"(clover\.com|cloverpublickey)", re.IGNORECASE)),
    ("Fiserv / First Data", re.compile(r"(firstdata|fiserv|payeezy)", re.IGNORECASE)),
    ("Elavon / Converge", re.compile(r"(convergepay|elavon)", re.IGNORECASE)),
    ("Global Payments / Heartland", re.compile(r"(globalpayments|heartlandportico)", re.IGNORECASE)),
    ("NMI", re.compile(r"(networkmerchants|collectjs|nmigateway)", re.IGNORECASE)),
    ("Stax / Fattmerchant", re.compile(r"(staxpayments|fattmerchant|staxjs)", re.IGNORECASE)),
    ("MeevoPay", re.compile(r"(meevopay|meevo_pay)", re.IGNORECASE)),
    ("Affirm", re.compile(r"(affirmpublickey|affirm\.com)", re.IGNORECASE)),
    ("Klarna", re.compile(r"(klarna\.com|klarnaclienttoken)", re.IGNORECASE)),
    ("Afterpay", re.compile(r"(afterpay\.com|clearpay)", re.IGNORECASE)),
    ("Sezzle", re.compile(r"(sezzle\.com|sezzlepublickey)", re.IGNORECASE)),
    ("Razorpay", re.compile(r"(razorpaykey|rzp_live_|rzp_test_)", re.IGNORECASE)),
    ("VNPay", re.compile(r"(vnp_tmncode|vnpayment\.vn|\bvnpay\b)", re.IGNORECASE)),
    ("MoMo", re.compile(r"(payment\.momo\.vn|momopartnercode)", re.IGNORECASE)),
    ("ZaloPay", re.compile(r"(zalopay\.vn|zalopayappid)", re.IGNORECASE)),
    ("OnePay", re.compile(r"(onepay\.vn|vpc_merchant)", re.IGNORECASE)),
    ("PayOS", re.compile(r"(payos\.vn|payosclientid)", re.IGNORECASE)),
    ("Xendit", re.compile(r"(xendit\.co|xnd_public_)", re.IGNORECASE)),
    ("Midtrans", re.compile(r"(midtrans\.com|mid-client-)", re.IGNORECASE)),
    ("Omise / Opn", re.compile(r"(omise\.co|pkey_live_|pkey_test_)", re.IGNORECASE)),
    ("Mollie", re.compile(r"(mollie\.com|\bpfl_)", re.IGNORECASE)),
    ("Recurly", re.compile(r"(recurlypublickey|recurly\.com)", re.IGNORECASE)),
    ("Chargebee", re.compile(r"(chargebee\.com|chargebeesite)", re.IGNORECASE)),
    ("CharityEngine", re.compile(r"(charityengine\.net)", re.IGNORECASE)),
    ("Nuvei", re.compile(r"(safecharge|nuvei\.com)", re.IGNORECASE)),
    ("Paysafe", re.compile(r"(paysafe\.com)", re.IGNORECASE)),
)

_PROCESSOR_KEY_RE = re.compile(
    r"(paymentprocessor|gatewaytype|paymentgateway|paymentprovider|merchantprovider|processorname|gatewayname|cardprocessor)",
    re.IGNORECASE,
)

_DISABLED_STRINGS = {"", "false", "0", "none", "disabled", "null", "off", "no"}


def _is_enabled_value(val: Any) -> bool:
    if val is None or val is False:
        return False
    if val is True:
        return True
    if isinstance(val, (int, float)):
        return val != 0
    if isinstance(val, str):
        return val.strip().lower() not in _DISABLED_STRINGS
    if isinstance(val, (list, dict)):
        return len(val) > 0
    return False


def extract_payment_config_hits_from_json(url: str, data: Any) -> list[dict[str, str]]:
    """Walk a JSON config response safely (no secrets/PII stored) to discover active payment providers."""
    hits: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    nodes = 0
    max_nodes = 400
    max_depth = 5

    def add_hit(provider: str, detail: str, is_url: bool = False) -> None:
        key = (provider, detail.lower())
        if key in seen:
            return
        seen.add(key)
        hits.append(
            {
                "provider": provider,
                "url": sanitize_text(url, 220),
                "detail": sanitize_text(detail, 120),
                "is_url": "true" if is_url else "false",
            }
        )

    def walk(obj: Any, depth: int) -> None:
        nonlocal nodes
        if depth > max_depth or nodes >= max_nodes:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                nodes += 1
                if nodes > max_nodes:
                    return
                ks = str(k)
                enabled = _is_enabled_value(v)
                if not enabled:
                    continue
                if isinstance(v, (bool, int, float, str)):
                    # Check processor/gateway enum keys like {"paymentProcessor": "CardConnect"}
                    if isinstance(v, str) and _PROCESSOR_KEY_RE.search(ks):
                        for provider, pat in _PAYMENT_CONFIG_SIGNATURES:
                            if pat.search(v):
                                add_hit(provider, f"config {ks}={sanitize_text(v, 40)}")
                    # Match key name ONLY when value is truthy/enabled
                    for provider, pat in _PAYMENT_CONFIG_SIGNATURES:
                        if pat.search(ks):
                            add_hit(provider, f"config key {ks} (enabled)")
                        elif isinstance(v, str) and pat.search(v):
                            is_u = v.strip().lower().startswith(("http://", "https://"))
                            # Never store raw API keys / tokens / secrets!
                            if is_u:
                                host = (urlparse(v.strip()).hostname or "").lower()
                                add_hit(provider, f"config {ks} -> {host}", is_url=True)
                            else:
                                add_hit(provider, f"config {ks} matched {provider}")
                else:
                    walk(v, depth + 1)
        elif isinstance(obj, list):
            for item in obj[:40]:
                nodes += 1
                if nodes > max_nodes:
                    return
                if isinstance(item, str):
                    if item.strip().lower() not in _DISABLED_STRINGS:
                        for provider, pat in _PAYMENT_CONFIG_SIGNATURES:
                            if pat.search(item):
                                add_hit(provider, f"config entry matched {provider}")
                elif isinstance(item, (dict, list)):
                    walk(item, depth + 1)

    walk(data, 0)
    return hits


def attach_payment_config_sniffer(
    page,
    hits_store: list[dict[str, str]],
    checkout_data: dict[str, Any] | None = None,
) -> None:
    """Passively inspect small JSON config/settings/checkout XHR responses for payment providers."""
    seen_keys: set[tuple[str, str]] = set()

    async def _handle(resp) -> None:
        try:
            if resp.status != 200:
                return
            rurl = resp.url or ""
            if not _PAYMENT_CONFIG_URL_RE.search(rurl):
                return
            ct = (resp.headers.get("content-type") or "").lower()
            if "json" not in ct:
                return
            raw_text = (await resp.text())[:65_536]
            data = json.loads(raw_text)
            if checkout_data is not None and isinstance(data, dict):
                if data.get("currency"):
                    checkout_data["currency"] = sanitize_text(str(data["currency"]), 12)
                if isinstance(data.get("payment_methods"), list):
                    checkout_data["payment_methods"] = [
                        sanitize_text(str(m), 60) for m in data["payment_methods"][:20]
                    ]
                if isinstance(data.get("totals"), dict) and data["totals"].get("currency_code"):
                    checkout_data["currency"] = sanitize_text(str(data["totals"]["currency_code"]), 12)
            for hit in extract_payment_config_hits_from_json(rurl, data):
                key = (hit["provider"], hit["detail"].lower())
                if key not in seen_keys and len(hits_store) < 60:
                    seen_keys.add(key)
                    hits_store.append(hit)
        except Exception:
            pass

    def _on_resp(resp) -> None:
        try:
            asyncio.get_running_loop().create_task(_handle(resp))
        except RuntimeError:
            pass

    page.on("response", _on_resp)


_APP_ASSET_CDN_SUFFIXES = (
    "cdn.shopify.com",
    "cloudfront.net",
    "azureedge.net",
    "akamaized.net",
    "fastly.net",
    "b-cdn.net",
    "hstatic.net",
    "dktcdn.net",
    "storage.googleapis.com",
    "s3.amazonaws.com",
)
_BLOCKED_BUNDLE_CDN_TOKENS = (
    "klaviyo", "googletagmanager", "facebook", "tiktok", "hotjar",
    "clarity", "sentry", "doubleclick", "yotpo", "google-analytics",
)


async def fetch_and_scan_js_bundles(
    script_srcs: list[str],
    root_url: str,
    proxy_url: str | None = None,
    dns_cache: dict[str, list[str]] | None = None,
    max_bundles: int = 6,
    max_bytes: int = 700_000,
) -> list[dict[str, str]]:
    """Fetch top app/checkout JS bundles (same-origin + app asset CDNs, SSRF-guarded)
    so modern SPA libraries & payment integrations hidden inside bundles can be fingerprinted."""
    import httpx
    from app.scanner.tier1_network import extract_apex_domain

    root_host = (urlparse(root_url).hostname or "").lower()
    root_apex = extract_apex_domain(root_host) if root_host else ""
    scored_candidates: list[tuple[int, str]] = []
    seen: set[str] = set()

    for src in script_srcs:
        if not src or src in seen or not src.startswith(("http://", "https://")):
            continue
        p = urlparse(src)
        h = (p.hostname or "").lower()
        path_low = p.path.lower()
        if not h or not path_low.endswith((".js", ".mjs")):
            continue
        same_apex = extract_apex_domain(h) == root_apex
        is_app_cdn = any(h == suf or h.endswith("." + suf) for suf in _APP_ASSET_CDN_SUFFIXES)
        if not same_apex:
            if not is_app_cdn:
                continue
            if any(tok in src.lower() for tok in _BLOCKED_BUNDLE_CDN_TOKENS):
                continue
            if not any(k in path_low for k in ("main", "app", "bundle", "checkout", "payment", "cart", "chunk", "/_next/static/", "/_nuxt/")):
                continue

        # Lower score = higher priority
        score = 50
        if any(k in path_low for k in ("checkout", "payment", "pay", "cart")):
            score = 5
        elif any(k in path_low for k in ("main", "app.", "app-", "index", "bundle")):
            score = 10
        elif any(k in path_low for k in ("/_next/static/chunks/", "/_nuxt/", "/assets/", "/static/js/")):
            score = 20
        elif any(k in path_low for k in ("polyfills", "vendor", "runtime", "inline")):
            score = 40
        elif not same_apex:
            score = 45
        seen.add(src)
        scored_candidates.append((score, src))

    scored_candidates.sort(key=lambda kv: kv[0])
    candidates = [u for _, u in scored_candidates[:max_bundles]]
    if not candidates:
        return []

    bundles: list[dict[str, str]] = []
    client_kwargs: dict[str, Any] = {"follow_redirects": False, "timeout": 6.0}
    if proxy_url:
        client_kwargs["proxy"] = proxy_url
    async with httpx.AsyncClient(**client_kwargs) as client:
        for url in candidates:
            try:
                await validate_url(url, cache=dns_cache)
                async with client.stream("GET", url) as resp:
                    if resp.status_code != 200:
                        continue
                    buf = bytearray()
                    async for chunk in resp.aiter_bytes():
                        buf.extend(chunk)
                        if len(buf) >= max_bytes:
                            buf = buf[:max_bytes]
                            break
                bundles.append({"url": url, "content": buf.decode("utf-8", errors="replace")})
            except Exception:
                continue
    return bundles


_RUNTIME_PAYMENT_KEY_MAP: tuple[tuple[str, str], ...] = (
    ("braintree", "Braintree"),
    ("paypal", "PayPal"),
    ("stripe", "Stripe"),
    ("adyen", "Adyen"),
    ("zuora", "Zuora"),
    ("authorizenet", "Authorize.net"),
    ("authorize_net", "Authorize.net"),
    ("worldpay", "Worldpay / Vantiv"),
    ("vantiv", "Worldpay / Vantiv"),
    ("klarna", "Klarna"),
    ("affirm", "Affirm"),
    ("afterpay", "Afterpay"),
    ("sezzle", "Sezzle"),
    ("vnpay", "VNPay"),
    ("momo", "MoMo"),
    ("zalopay", "ZaloPay"),
    ("onepay", "OnePay"),
    ("payos", "PayOS"),
    ("square", "Square"),
    ("cybersource", "CyberSource"),
    ("cardconnect", "CardConnect / CardPointe"),
    ("mollie", "Mollie"),
    ("razorpay", "Razorpay"),
    ("xendit", "Xendit"),
    ("midtrans", "Midtrans"),
    ("omise", "Omise / Opn"),
    ("applepay", "Apple Pay"),
    ("googlepay", "Google Pay"),
)


def extract_runtime_checkout_payment_hits(
    page_url: str,
    platform_meta: dict[str, Any] | None,
) -> list[dict[str, str]]:
    """Map non-PII Magento checkoutConfig / WooCommerce wcSettings payment keys to canonical providers."""
    if not platform_meta:
        return []
    hits: list[dict[str, str]] = []
    seen: set[str] = set()
    sources = (
        ("Magento checkoutConfig", platform_meta.get("magento_payment_methods") or []),
        ("WooCommerce wcSettings", platform_meta.get("woocommerce_payment_methods") or []),
    )
    for label, keys in sources:
        for raw_key in keys:
            k_low = str(raw_key or "").lower()
            for needle, provider in _RUNTIME_PAYMENT_KEY_MAP:
                if needle in k_low and provider not in seen:
                    seen.add(provider)
                    hits.append(
                        {
                            "provider": provider,
                            "url": sanitize_text(page_url, 220),
                            "detail": sanitize_text(f"{label}: {raw_key}", 120),
                            "is_url": "false",
                        }
                    )
                    break
    return hits


def attach_websocket_listener(
    page,
    ws_store: list[str],
    network_log: list[dict[str, Any]],
    max_ws: int = 30,
) -> None:
    def _on_ws(ws) -> None:
        try:
            url = str(getattr(ws, "url", "") or "")
            if not url or len(ws_store) >= max_ws:
                return
            clean = sanitize_text(url, 320)
            if clean not in ws_store:
                ws_store.append(clean)
            network_log.append(
                {
                    "url": clean,
                    "method": "WS",
                    "resource_type": "websocket",
                    "status": 101,
                    "mime_type": None,
                    "domain": (urlparse(url).hostname or "").lower(),
                }
            )
        except Exception:
            pass

    page.on("websocket", _on_ws)


async def extract_page_snapshot(
    page,
    network_log: list[dict[str, Any]],
    main_response_headers: dict[str, str] | None,
    main_status: int | None,
    requested_url: str,
    tier: int = 3,
    js_probe_paths: list[str] | None = None,
    dom_prop_rules: list[dict[str, Any]] | None = None,
    payment_config_hits: list[dict[str, str]] | None = None,
    websockets: list[str] | None = None,
) -> dict[str, Any]:
    from app.scanner.tier1_network import extract_apex_domain

    dom_data = await page.evaluate(DOM_EXTRACT_SCRIPT)
    js_globals = await page.evaluate(JS_GLOBALS_PROBE)
    # Dynamically probe exact dotted JS paths from loaded rules (no generic window-key
    # fallback that causes sessionStorage/window.jQuery/window.grecaptcha false positives!).
    if js_probe_paths:
        try:
            dyn_hits = await page.evaluate(JS_DYNAMIC_PATHS_PROBE, js_probe_paths)
            if isinstance(dyn_hits, dict):
                js_globals.update(dyn_hits)
        except Exception:
            pass
    # Evaluate real DOM JS properties (fixes Preact/React/Vue/Angular DOM property rules).
    dom_properties: dict[str, dict[str, Any]] = {}
    if dom_prop_rules:
        try:
            props_res = await page.evaluate(DOM_PROPERTIES_PROBE, dom_prop_rules)
            if isinstance(props_res, dict):
                dom_properties = props_res
        except Exception:
            pass

    # Best-effort globals inside (same-origin accessible) frames.
    frame_globals: dict[str, Any] = {}
    for frame in page.frames:
        if frame == page.main_frame or not frame.url.startswith(("http://", "https://")):
            continue
        try:
            fg = await frame.evaluate(JS_GLOBALS_PROBE)
            for k, v in (fg or {}).items():
                frame_globals.setdefault(k, v)
        except Exception:
            continue
    js_globals.update({k: v for k, v in frame_globals.items() if k not in js_globals})

    frame_urls = [f.url for f in page.frames if f.url and f.url.startswith(("http://", "https://"))]
    all_iframes = list(dict.fromkeys([*(dom_data.get("iframes") or []), *frame_urls]))

    # Filter cookies to FIRST-PARTY domain only so third-party iframe cookies
    # (e.g. Cloudflare widget cookie on an Akamai site) don't bleed attribution.
    target_host = (urlparse(page.url or requested_url).hostname or "").lower()
    target_apex = extract_apex_domain(target_host) if target_host else ""
    cookies_raw = await page.context.cookies()
    cookies = []
    for c in cookies_raw:
        if not c.get("name"):
            continue
        cdom = str(c.get("domain") or "").lstrip(".").lower()
        if target_apex and cdom and cdom != target_apex and not cdom.endswith("." + target_apex):
            continue
        cookies.append(
            {
                "name": sanitize_text(c.get("name", ""), 128),
                "value": sanitize_text(c.get("value", "") or "", 80),
                "secure": bool(c.get("secure")),
                "http_only": bool(c.get("httpOnly")),
                "same_site": c.get("sameSite"),
                "domain": c.get("domain"),
            }
        )

    headers = {k.lower(): v for k, v in (main_response_headers or {}).items()}
    net_urls = [r.get("url", "") for r in network_log]
    html_str = dom_data.get("html", "")
    challenges = detect_challenges(
        status_code=main_status,
        headers=headers,
        cookies=cookies,
        html=html_str,
        title=dom_data.get("title"),
        network_urls=net_urls,
        iframe_urls=all_iframes,
    )

    # Best-effort bounded read of active Service Worker registrations (push/PWA SDKs)
    service_workers: list[str] = []
    try:
        sw_urls = await asyncio.wait_for(
            page.evaluate("""
                async () => {
                  try {
                    if (!navigator.serviceWorker || !navigator.serviceWorker.getRegistrations) return [];
                    const regs = await navigator.serviceWorker.getRegistrations();
                    return regs.slice(0, 10).map(r => (r.active && r.active.scriptURL) || (r.installing && r.installing.scriptURL) || (r.waiting && r.waiting.scriptURL) || '').filter(Boolean);
                  } catch (_) { return []; }
                }
            """),
            timeout=1.0,
        )
        if isinstance(sw_urls, list):
            service_workers = [sanitize_text(str(u), 240) for u in sw_urls[:10] if u]
    except Exception:
        service_workers = []

    platform_meta = dom_data.get("platformMeta") or {}
    merged_pay_hits = list(payment_config_hits or [])
    merged_pay_hits.extend(extract_runtime_checkout_payment_hits(page.url or requested_url, platform_meta))
    all_script_srcs = list(dict.fromkeys([*(dom_data.get("scriptSrcs") or []), *service_workers]))

    return {
        "url": requested_url,
        "final_url": page.url,
        "tier": tier,
        "status_code": main_status,
        "title": dom_data.get("title"),
        "headers": headers,
        "cookies": cookies,
        "meta": dom_data.get("meta") or {},
        "script_srcs": all_script_srcs,
        "inline_scripts": dom_data.get("inlineScripts") or [],
        "stylesheets": dom_data.get("stylesheets") or [],
        "iframes": all_iframes,
        "internal_links": dom_data.get("links") or [],
        "dom_elements": dom_data.get("domElements") or [],
        "dom_properties": dom_properties,
        "platform_meta": platform_meta,
        "payment_forms": dom_data.get("paymentForms") or {"forms": [], "payLinks": [], "badges": []},
        "payment_config_hits": merged_pay_hits,
        "websockets": list(websockets or []),
        "service_workers": service_workers,
        "json_ld_types": dom_data.get("jsonLdTypes") or [],
        "css_var_prefixes": dom_data.get("cssVarPrefixes") or [],
        "is_blocked_page": is_hard_block_page(main_status, challenges, html_str),
        "html": html_str,
        "js_globals": js_globals or {},
        "network_requests": list(network_log),
        "challenge_detected": challenges,
    }


async def scan_page_with_browser(
    session: BrowserSession,
    url: str,
    label: str = "root",
    tier: int = 3,
    save_screenshots: bool = False,
    screenshot_dir: Path | None = None,
    timeout: float = 30.0,
    js_probe_paths: list[str] | None = None,
    dom_prop_rules: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, str] | None, str | None]:
    started = time.perf_counter()
    page = await session.context.new_page()
    network_log: list[dict[str, Any]] = []
    payment_config_hits: list[dict[str, str]] = []
    ws_log: list[str] = []
    attach_network_listeners(page, network_log)
    attach_payment_config_sniffer(page, payment_config_hits)
    attach_websocket_listener(page, ws_log, network_log)
    shot: dict[str, str] | None = None
    error_msg: str | None = None

    try:
        resp = await asyncio.wait_for(
            page.goto(url, wait_until="domcontentloaded", timeout=int(timeout * 1000)),
            timeout=timeout + 2,
        )
        # Brief soft wait for deferred JS/payment/CAPTCHA SDKs (never tries to wait out challenges)
        try:
            await page.wait_for_load_state("networkidle", timeout=4500)
        except Exception:
            pass

        main_status = resp.status if resp else None
        main_headers = await resp.all_headers() if resp else {}

        snapshot = await extract_page_snapshot(
            page,
            network_log=network_log,
            main_response_headers=main_headers,
            main_status=main_status,
            requested_url=url,
            tier=tier,
            js_probe_paths=js_probe_paths,
            dom_prop_rules=dom_prop_rules,
            payment_config_hits=payment_config_hits,
            websockets=ws_log,
        )
        snapshot["label"] = label
        snapshot["duration_ms"] = int((time.perf_counter() - started) * 1000)

        if save_screenshots and screenshot_dir is not None:
            shot_label = f"{label} (challenge detected)" if snapshot["challenge_detected"] else label
            shot = await capture_screenshot(page, screenshot_dir, f"{label}.jpg", shot_label, page.url)
        return snapshot, shot, error_msg
    except Exception as exc:
        error_msg = sanitize_text(str(exc), 250)
        return {
            "url": url,
            "final_url": page.url if not page.is_closed() else url,
            "label": label,
            "tier": tier,
            "status_code": None,
            "title": None,
            "headers": {},
            "cookies": [],
            "meta": {},
            "script_srcs": [],
            "inline_scripts": [],
            "stylesheets": [],
            "iframes": [],
            "internal_links": [],
            "dom_elements": [],
            "html": "",
            "js_globals": {},
            "network_requests": network_log,
            "challenge_detected": [],
            "duration_ms": int((time.perf_counter() - started) * 1000),
            "error": error_msg,
        }, shot, error_msg
    finally:
        try:
            await asyncio.wait_for(page.close(), timeout=5.0)
        except Exception:
            pass
