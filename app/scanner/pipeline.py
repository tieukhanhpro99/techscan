from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.config import Settings
from app.database import Database
from app.events import ScanEventBus
from app.models import DISPLAY_CATEGORIES, ScanRequest
from app.scanner.platform_insights import extract_platform_insights
from app.scanner.tier1_network import run_tier1
from app.scanner.tier2_http import run_tier2
from app.scanner.tier3_browser import (
    BrowserSession,
    detect_challenges,
    fetch_and_scan_js_bundles,
    is_hard_block_page,
    scan_page_with_browser,
)
from app.scanner.tier4_crawler import has_ecommerce_signals, run_tier4
from app.scanner.tier5_rules import RuleEngine
from app.security import SSRFError, sanitize_text, validate_proxy_url, validate_url


class ScanPipeline:
    def __init__(
        self,
        settings: Settings,
        db: Database,
        event_bus: ScanEventBus,
        rule_engine: RuleEngine,
    ):
        self.settings = settings
        self.db = db
        self.event_bus = event_bus
        self.rule_engine = rule_engine
        self.fast_sem = asyncio.Semaphore(settings.max_concurrent_fast_scans)
        self.browser_sem = asyncio.Semaphore(settings.max_concurrent_browsers)

    async def execute(self, job_id: str, req: ScanRequest) -> dict[str, Any]:
        started = time.perf_counter()
        created_at = datetime.now(timezone.utc).isoformat()
        parsed = urlparse(req.url)
        domain = (parsed.hostname or "").lower()
        tier_errors: dict[str, str] = {}
        warnings: list[str] = []
        screenshots: list[dict[str, str]] = []
        dns_cache: dict[str, list[str]] = {}
        screenshot_dir = self.settings.screenshot_dir / job_id

        bypass_note: str | None = None
        bypass_attempted = False
        bypass_succeeded: bool | None = None
        if req.use_stealth == "on":
            bypass_note = "Stealth browser requested (Camoufox preferred, Playwright stealth fallback)."
        elif req.use_stealth == "auto":
            bypass_note = "Auto stealth: will retry with stealth browser if a challenge is detected."
        # Preserve the DB row's creation timestamp (not execution time).
        try:
            _existing = self.db.get_scan(job_id)
            if _existing and _existing.get("created_at"):
                created_at = str(_existing["created_at"])
        except Exception:
            pass

        self.db.set_scan_status(job_id, "running")
        self.event_bus.publish(job_id, "progress", f"Starting {req.depth} scan for {req.url}", progress=3, tier=0)

        try:
            proxy_url = validate_proxy_url(req.proxy_url or self.settings.default_proxy_url or None)
        except ValueError as exc:
            report = self._build_failed_report(job_id, req, domain, created_at, started, str(exc))
            self.db.save_report(job_id, report)
            self.event_bus.publish(job_id, "error", str(exc), progress=100, tier=0, data={"status": "failed"})
            return report

        async def _run_all() -> dict[str, Any]:
            nonlocal tier_errors, bypass_attempted, bypass_succeeded, bypass_note

            # SSRF pre-check before touching DNS/TLS/HTTP
            try:
                _, resolved_ips = await validate_url(req.url, cache=dns_cache)
            except SSRFError as exc:
                return self._build_failed_report(job_id, req, domain, created_at, started, f"SSRF blocked: {exc}")

            # --- Tier 1: Network, DNS & TLS ---
            self.event_bus.publish(job_id, "progress", f"Tier 1: Resolving DNS, TLS certificate & ASN/CIDR for {domain}…", progress=12, tier=1)
            dns_res: dict[str, Any] = {"host": domain, "records": {}, "spf_services": [], "dmarc": [], "verification_tokens": [], "inferred_providers": [], "asn_matches": []}
            tls_res: dict[str, Any] | None = None
            async with self.fast_sem:
                dns_res, tls_res, t1_err = await run_tier1(
                    req.url,
                    timeout=float(self.settings.tier1_timeout),
                    resolved_ips=resolved_ips,
                )
                tier_errors.update(t1_err)

            self.event_bus.publish(
                job_id,
                "progress",
                f"Tier 1 complete: {len(dns_res.get('asn_matches', []))} cloud/CDN IP match(es), TLS {tls_res.get('tls_version') if tls_res else 'n/a'}",
                progress=25,
                tier=1,
            )

            # --- Tier 2: HTTP Headers, Cookies & Read-only Probes ---
            self.event_bus.publish(job_id, "progress", "Tier 2: Fetching HTTP headers, redirects, metadata & read-only probes…", progress=32, tier=2)
            tier2_res: dict[str, Any] = {
                "final_url": req.url,
                "status_code": None,
                "http_version": None,
                "redirect_chain": [],
                "headers": {},
                "cookies": [],
                "security_headers": {"headers": {}, "present_count": 0, "total_checked": 6, "score": 0, "grade": "F"},
                "html": "",
                "html_signals": {},
                "robots_txt": {"found": False},
                "sitemap_xml": {"found": False, "url_count": 0, "urls": []},
                "security_txt": {"found": False},
                "favicon": {"found": False},
                "probes": [],
            }
            async with self.fast_sem:
                try:
                    tier2_res, t2_err = await run_tier2(
                        req.url,
                        timeout=float(self.settings.tier2_timeout),
                        max_response_bytes=self.settings.max_response_bytes,
                        proxy_url=proxy_url,
                        dns_cache=dns_cache,
                    )
                    tier_errors.update(t2_err)
                except SSRFError as exc:
                    return self._build_failed_report(job_id, req, domain, created_at, started, f"SSRF blocked during redirect: {exc}")

            final_url = tier2_res.get("final_url") or req.url
            req_path = urlparse(req.url).path.rstrip("/")
            final_path = urlparse(final_url).path.rstrip("/")
            if req_path and (
                not final_path
                or any(k in final_path.lower() for k in ("/login", "/signin", "/account/login"))
            ):
                warnings.append(
                    f"Requested path '{req_path}' redirected to '{final_path or '/'}' "
                    "(likely requires authentication). Detected signals reflect the destination page."
                )
            t2_html_sigs = tier2_res.get("html_signals") or {}
            pages_for_rules: list[dict[str, Any]] = [
                {
                    "url": final_url,
                    "tier": 2,
                    "headers": tier2_res.get("headers") or {},
                    "cookies": tier2_res.get("cookies_with_values") or tier2_res.get("cookies") or [],
                    "meta": t2_html_sigs.get("meta") or {},
                    "html": tier2_res.get("html") or "",
                    "script_srcs": t2_html_sigs.get("script_srcs") or [],
                    "stylesheets": t2_html_sigs.get("stylesheets") or [],
                    "iframes": t2_html_sigs.get("iframes") or [],
                    "inline_scripts": t2_html_sigs.get("inline_scripts") or [],
                    "dom_elements": [],
                    "network_requests": [],
                    "js_globals": {},
                }
            ]

            all_challenges = detect_challenges(
                status_code=tier2_res.get("status_code"),
                headers=tier2_res.get("headers"),
                cookies=tier2_res.get("cookies"),
                html=tier2_res.get("html") or "",
                title=t2_html_sigs.get("title"),
                network_urls=[],
                iframe_urls=t2_html_sigs.get("iframes") or [],
            )
            pages_for_rules[0]["is_blocked_page"] = is_hard_block_page(
                tier2_res.get("status_code"),
                all_challenges,
                tier2_res.get("html") or "",
            )

            self.event_bus.publish(
                job_id,
                "progress",
                f"Tier 2 complete: HTTP {tier2_res.get('status_code')} ({tier2_res.get('http_version') or 'n/a'}), "
                f"{sum(1 for p in tier2_res.get('probes', []) if p.get('found'))} probe hit(s)",
                progress=46,
                tier=2,
            )

            crawled_summaries: list[dict[str, Any]] = []
            network_requests_all: list[dict[str, Any]] = []
            cart_probe_result: dict[str, Any] = {
                "status": "not_run",
                "reason": "Requires standard/deep depth with safe_cart_probe enabled.",
                "product_url": None,
                "cart_url": None,
                "checkout_url": None,
                "hard_stop_triggered": False,
                "signals_captured": {},
                "steps": [],
                "screenshots": [],
            }
            page_title = t2_html_sigs.get("title")
            root_html_for_block = tier2_res.get("html") or ""
            root_status_for_block = tier2_res.get("status_code")

            # --- Tier 3 & Tier 4: Headless Browser ---
            if req.depth == "fast" and req.safe_cart_probe:
                warnings.append(
                    "safe_cart_probe is ignored at depth=fast (fast = Tier 1 + Tier 2 only). "
                    "Use standard/deep depth for the cart probe."
                )
            js_probe_paths = self.rule_engine.get_js_probe_paths()
            dom_prop_rules = self.rule_engine.get_dom_property_rules()

            if req.depth in {"standard", "deep"}:
                initial_blocking = _has_blocking_challenge(
                    all_challenges, root_status_for_block, root_html_for_block
                )
                # Stealth for `on`, or `auto` when Tier 2 already saw a blocking WAF challenge.
                initial_stealth = req.use_stealth == "on" or (
                    req.use_stealth == "auto" and initial_blocking
                )
                if initial_stealth:
                    bypass_attempted = True
                self.event_bus.publish(
                    job_id, "progress",
                    f"Tier 3: Launching {'stealth ' if initial_stealth else ''}headless browser session…",
                    progress=52, tier=3,
                )

                async with self.browser_sem:
                    try:
                        # Single browser session at a time inside browser_sem so RAM stays bounded.
                        active_stealth = initial_stealth
                        should_run_cart = bool(req.safe_cart_probe)
                        t4_res = None

                        async with BrowserSession(
                            proxy_url=proxy_url,
                            timeout_ms=int(self.settings.tier3_timeout * 1000),
                            max_requests=self.settings.max_requests_per_job,
                            dns_cache=dns_cache,
                            use_stealth=active_stealth,
                            block_images=not req.save_screenshots,
                            on_fallback=lambda msg: (
                                warnings.append(msg),
                                self.event_bus.publish(job_id, "progress", msg, progress=54, tier=3),
                            ),
                        ) as session:
                            root_snap, root_shot, root_err = await scan_page_with_browser(
                                session=session,
                                url=final_url,
                                label="root",
                                tier=3,
                                save_screenshots=req.save_screenshots,
                                screenshot_dir=screenshot_dir if req.save_screenshots else None,
                                timeout=float(self.settings.tier3_timeout),
                                js_probe_paths=js_probe_paths,
                                dom_prop_rules=dom_prop_rules,
                            )
                            need_auto_retry = (
                                req.use_stealth == "auto"
                                and not bypass_attempted
                                and _has_blocking_challenge(
                                    root_snap.get("challenge_detected") or [],
                                    root_snap.get("status_code"),
                                    root_snap.get("html") or "",
                                )
                            )
                            if not need_auto_retry and (req.depth == "deep" or should_run_cart):
                                if should_run_cart and not has_ecommerce_signals([*pages_for_rules, root_snap]):
                                    warnings.append(
                                        "No strong e-commerce signals detected on landing page; still attempting Safe Cart Probe as requested."
                                    )
                                dom_links = list(
                                    dict.fromkeys([
                                        *(root_snap.get("internal_links") or []),
                                        *(t2_html_sigs.get("internal_links") or []),
                                    ])
                                )
                                sitemap_urls = (tier2_res.get("sitemap_xml") or {}).get("urls") or []
                                t4_res = await run_tier4(
                                    session=session,
                                    root_url=root_snap.get("final_url") or final_url,
                                    dom_links=dom_links,
                                    sitemap_urls=sitemap_urls,
                                    depth=req.depth,
                                    max_pages=req.max_pages,
                                    safe_cart_probe=should_run_cart,
                                    save_screenshots=req.save_screenshots,
                                    screenshot_dir=screenshot_dir if req.save_screenshots else None,
                                    timeout=float(self.settings.tier4_timeout),
                                    on_event=lambda msg: self.event_bus.publish(job_id, "progress", msg, progress=78, tier=4),
                                    js_probe_paths=js_probe_paths,
                                    dom_prop_rules=dom_prop_rules,
                                )

                        # First session is now CLOSED before any retry session starts.
                        if root_shot:
                            screenshots.append(root_shot)
                        if root_err:
                            tier_errors["tier3_browser"] = root_err
                        pages_for_rules.append(root_snap)
                        crawled_summaries.append(_summarize_page(root_snap))
                        network_requests_all.extend(root_snap.get("network_requests") or [])
                        if root_snap.get("title"):
                            page_title = root_snap["title"]
                        if root_snap.get("html"):
                            root_html_for_block = root_snap["html"]
                        if root_snap.get("status_code"):
                            root_status_for_block = root_snap["status_code"]
                        for ch in root_snap.get("challenge_detected") or []:
                            if ch not in all_challenges:
                                all_challenges.append(ch)

                        if all_challenges:
                            self.event_bus.publish(
                                job_id,
                                "progress",
                                f"Challenge/CAPTCHA detected: {', '.join(all_challenges)}",
                                progress=65,
                                tier=3,
                                data={"challenge_detected": all_challenges},
                            )
                        else:
                            self.event_bus.publish(
                                job_id,
                                "progress",
                                f"Tier 3 complete: captured {len(root_snap.get('network_requests', []))} requests, "
                                f"{len(root_snap.get('iframes', []))} iframe(s), {len(root_snap.get('js_globals', {}))} JS global(s)",
                                progress=68,
                                tier=3,
                            )

                        # Auto retry runs sequentially AFTER the first browser closed,
                        # and runs Tier 4 inside the surviving session.
                        if need_auto_retry:
                            bypass_attempted = True
                            active_stealth = True
                            self.event_bus.publish(
                                job_id, "progress",
                                "Tier 3: blocking challenge detected — retrying root page with stealth browser (auto)…",
                                progress=66, tier=3,
                            )
                            try:
                                async with BrowserSession(
                                    proxy_url=proxy_url,
                                    timeout_ms=int(self.settings.tier3_timeout * 1000),
                                    max_requests=self.settings.max_requests_per_job,
                                    dns_cache=dns_cache,
                                    use_stealth=True,
                                    block_images=not req.save_screenshots,
                                    on_fallback=lambda msg: warnings.append(msg),
                                ) as stealth_session:
                                    snap2, shot2, err2 = await scan_page_with_browser(
                                        session=stealth_session,
                                        url=final_url,
                                        label="root",
                                        tier=3,
                                        save_screenshots=req.save_screenshots,
                                        screenshot_dir=screenshot_dir if req.save_screenshots else None,
                                        timeout=float(self.settings.tier3_timeout),
                                        js_probe_paths=js_probe_paths,
                                        dom_prop_rules=dom_prop_rules,
                                    )
                                    ch_before = len(root_snap.get("challenge_detected") or [])
                                    ch_after = len(snap2.get("challenge_detected") or [])
                                    bypass_succeeded = ch_after == 0 or ch_after < ch_before
                                    if bypass_succeeded or len(snap2.get("script_srcs") or []) > len(root_snap.get("script_srcs") or []):
                                        root_snap = snap2
                                        if shot2:
                                            screenshots.append(shot2)
                                        if len(pages_for_rules) > 1:
                                            pages_for_rules[1] = root_snap
                                        if crawled_summaries:
                                            crawled_summaries[0] = _summarize_page(root_snap)
                                        network_requests_all.extend(root_snap.get("network_requests") or [])
                                        if root_snap.get("title"):
                                            page_title = root_snap["title"]
                                        if root_snap.get("html"):
                                            root_html_for_block = root_snap["html"]
                                        if root_snap.get("status_code"):
                                            root_status_for_block = root_snap["status_code"]
                                        for ch in root_snap.get("challenge_detected") or []:
                                            if ch not in all_challenges:
                                                all_challenges.append(ch)
                                    if err2 and not bypass_succeeded:
                                        tier_errors["tier3_stealth_retry"] = err2

                                    if req.depth == "deep" or should_run_cart:
                                        if should_run_cart and not has_ecommerce_signals(pages_for_rules):
                                            warnings.append(
                                                "No strong e-commerce signals detected on landing page; still attempting Safe Cart Probe as requested."
                                            )
                                        dom_links = list(
                                            dict.fromkeys([
                                                *(root_snap.get("internal_links") or []),
                                                *(t2_html_sigs.get("internal_links") or []),
                                            ])
                                        )
                                        sitemap_urls = (tier2_res.get("sitemap_xml") or {}).get("urls") or []
                                        t4_res = await run_tier4(
                                            session=stealth_session,
                                            root_url=root_snap.get("final_url") or final_url,
                                            dom_links=dom_links,
                                            sitemap_urls=sitemap_urls,
                                            depth=req.depth,
                                            max_pages=req.max_pages,
                                            safe_cart_probe=should_run_cart,
                                            save_screenshots=req.save_screenshots,
                                            screenshot_dir=screenshot_dir if req.save_screenshots else None,
                                            timeout=float(self.settings.tier4_timeout),
                                            on_event=lambda msg: self.event_bus.publish(job_id, "progress", msg, progress=78, tier=4),
                                            js_probe_paths=js_probe_paths,
                                            dom_prop_rules=dom_prop_rules,
                                        )
                            except Exception as exc:
                                bypass_succeeded = False
                                msg = f"Stealth retry failed: {sanitize_text(str(exc), 200)}"
                                tier_errors["tier3_stealth_retry"] = msg
                                warnings.append(msg)
                        elif bypass_attempted and req.use_stealth in {"on", "auto"}:
                            bypass_succeeded = not _has_blocking_challenge(
                                root_snap.get("challenge_detected") or [],
                                root_snap.get("status_code"),
                                root_snap.get("html") or "",
                            )

                        if t4_res is not None:
                            t4_pages, t4_shots, cart_probe_result, t4_err = t4_res
                            pages_for_rules.extend(t4_pages)
                            screenshots.extend(t4_shots)
                            tier_errors.update(t4_err)
                            for tp in t4_pages:
                                crawled_summaries.append(_summarize_page(tp))
                                network_requests_all.extend(tp.get("network_requests") or [])
                                for ch in tp.get("challenge_detected") or []:
                                    if ch not in all_challenges:
                                        all_challenges.append(ch)
                    except Exception as exc:
                        msg = f"Browser tier unavailable/failed: {sanitize_text(str(exc), 220)}"
                        tier_errors["tier3_browser"] = msg
                        warnings.append(msg)
                        self.event_bus.publish(job_id, "progress", msg, progress=68, tier=3)

            # Fetch top app JS bundles (standard/deep) to fingerprint bundled SPA libraries.
            js_bundles: list[dict[str, str]] = []
            if req.depth in {"standard", "deep"}:
                all_script_srcs = list(
                    dict.fromkeys(
                        src
                        for p in pages_for_rules
                        for src in (p.get("script_srcs") or [])
                    )
                )
                try:
                    js_bundles = await asyncio.wait_for(
                        fetch_and_scan_js_bundles(
                            all_script_srcs,
                            root_url=final_url,
                            proxy_url=proxy_url,
                            dns_cache=dns_cache,
                            max_bundles=6,
                            max_bytes=700_000,
                        ),
                        timeout=12.0,
                    )
                except Exception:
                    js_bundles = []

            # --- Tier 5: Multi-Source Rule Engine & Unknown SDK Discovery ---
            self.event_bus.publish(job_id, "progress", "Tier 5: Matching Wappalyzer + custom rules & discovering unknown SDKs…", progress=88, tier=5)
            csp_domains = tier2_res.get("csp_domains") or []
            favicon_mmh3 = (tier2_res.get("favicon") or {}).get("mmh3_hash")
            signals = {
                "root_url": final_url,
                "dns_records": dns_res.get("records") or {},
                "cert_issuer": (tls_res or {}).get("issuer") or "",
                "robots_txt": (tier2_res.get("robots_txt") or {}).get("preview") or "",
                "probes": tier2_res.get("probes") or [],
                "pages": pages_for_rules,
                "csp_domains": csp_domains,
                "favicon_mmh3": favicon_mmh3,
                "js_bundles": js_bundles,
            }
            technologies, unmatched = self.rule_engine.analyze(signals)

            platform_insights = extract_platform_insights(
                root_url=final_url,
                pages=pages_for_rules,
                probes=tier2_res.get("probes") or [],
                manifest=tier2_res.get("manifest"),
                oidc_config=tier2_res.get("oidc_config"),
                csp_domains=csp_domains,
                checkout_data=cart_probe_result.get("detected_checkout_data"),
                technologies=technologies,
                unmatched=unmatched,
                dns=dns_res,
                headers=tier2_res.get("headers") or {},
            )

            grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for tech in technologies:
                grouped[tech["display_group"]].append(tech)
            ordered_grouped = {g: grouped[g] for g in DISPLAY_CATEGORIES if g in grouped}
            for g, items in grouped.items():
                if g not in ordered_grouped:
                    ordered_grouped[g] = items

            # Determine overall scan_status (passive embedded CAPTCHA widgets on HTTP 200
            # should not mark a healthy scan as "challenged").
            if is_hard_block_page(root_status_for_block, all_challenges, root_html_for_block):
                scan_status = "blocked" if root_status_for_block in {403, 429, 503} else "challenged"
            elif _has_blocking_challenge(all_challenges, root_status_for_block, root_html_for_block):
                scan_status = "challenged"
            elif tier_errors:
                scan_status = "partial"
            else:
                scan_status = "completed"

            duration_ms = int((time.perf_counter() - started) * 1000)
            completed_at = datetime.now(timezone.utc).isoformat()
            sec_headers = tier2_res.get("security_headers") or {"headers": {}, "present_count": 0, "total_checked": 6, "score": 0, "grade": "F"}

            # Deduplicate network requests cleanly for display (cap 300 entries)
            deduped_net = _dedupe_network_requests(network_requests_all, limit=300)

            summary = {
                "domain": (urlparse(final_url).hostname or domain).lower(),
                "url": req.url,
                "final_url": final_url,
                "http_status": tier2_res.get("status_code"),
                "http_version": tier2_res.get("http_version"),
                "title": page_title,
                "duration_ms": duration_ms,
                "technology_count": len(technologies),
                "security_score": sec_headers.get("score", 0),
                "security_grade": sec_headers.get("grade", "F"),
                "challenge_detected": all_challenges,
                "bypass_requested": req.use_stealth,
                "bypass_attempted": bypass_attempted,
                "bypass_succeeded": bypass_succeeded,
                "bypass_note": bypass_note,
                "cart_probe_status": cart_probe_result.get("status", "not_run"),
                "pages_crawled": len(crawled_summaries),
                "unmatched_domains_count": len(unmatched.get("unmatched_third_party_domains", [])),
            }

            raw_payload = None
            if req.include_raw:
                raw_payload = {
                    "html_preview": (tier2_res.get("html") or "")[:30_000],
                    "inline_scripts_count": len(t2_html_sigs.get("inline_scripts") or []),
                    "headers": tier2_res.get("headers") or {},
                    "dns": dns_res,
                    "tls": tls_res,
                    "redirect_chain": tier2_res.get("redirect_chain") or [],
                    "pages_meta": [
                        {
                            "url": p.get("url"),
                            "meta": p.get("meta"),
                            "js_globals": p.get("js_globals"),
                            "html_preview": (p.get("html") or "")[:5000],
                        }
                        for p in pages_for_rules
                    ],
                }

            return {
                "id": job_id,
                "job_id": job_id,
                "url": req.url,
                "domain": summary["domain"],
                "depth": req.depth,
                "scan_status": scan_status,
                "created_at": created_at,
                "completed_at": completed_at,
                "duration_ms": duration_ms,
                "summary": summary,
                "technologies": technologies,
                "technologies_by_group": ordered_grouped,
                "unmatched_signals": unmatched,
                "dns": dns_res,
                "tls": tls_res,
                "security_headers": sec_headers,
                "redirect_chain": tier2_res.get("redirect_chain") or [],
                "response_headers": tier2_res.get("headers") or {},
                # Cookie values are used for rule matching only; never persisted.
                "cookies": [
                    {k: v for k, v in c.items() if k != "value"}
                    for c in (tier2_res.get("cookies") or [])
                ],
                "robots_txt": tier2_res.get("robots_txt"),
                "sitemap_xml": tier2_res.get("sitemap_xml"),
                "security_txt": tier2_res.get("security_txt"),
                "favicon": tier2_res.get("favicon"),
                "probes": tier2_res.get("probes") or [],
                "crawled_pages": crawled_summaries,
                "cart_probe_result": cart_probe_result,
                "network_requests": deduped_net,
                "screenshots": _dedupe_screenshots(screenshots),
                "challenge_detected": all_challenges,
                "bypass_attempted": bypass_attempted,
                "bypass_succeeded": bypass_succeeded,
                "bypass_note": bypass_note,
                "tier_errors": tier_errors,
                "warnings": warnings,
                "platform_insights": platform_insights,
                "csp_domains": csp_domains,
                "raw": raw_payload,
            }

        try:
            report = await asyncio.wait_for(_run_all(), timeout=float(self.settings.job_timeout))
        except TimeoutError:
            report = self._build_failed_report(
                job_id, req, domain, created_at, started, f"Scan exceeded JOB_TIMEOUT ({self.settings.job_timeout}s)."
            )
        except Exception as exc:
            report = self._build_failed_report(
                job_id, req, domain, created_at, started, f"Unexpected scan error: {sanitize_text(str(exc), 250)}"
            )

        self.db.save_report(job_id, report)
        final_status = report.get("scan_status", "completed")
        if final_status == "failed":
            self.event_bus.publish(
                job_id,
                "error",
                report.get("tier_errors", {}).get("fatal", "Scan failed"),
                progress=100,
                tier=5,
                data={"status": final_status},
            )
        else:
            self.event_bus.publish(
                job_id,
                "done",
                f"Scan {final_status}: {report['summary']['technology_count']} technologies detected in {report['duration_ms']} ms",
                progress=100,
                tier=5,
                data={"status": final_status, "technology_count": report["summary"]["technology_count"]},
            )
        return report

    def _build_failed_report(
        self,
        job_id: str,
        req: ScanRequest,
        domain: str,
        created_at: str,
        started: float,
        reason: str,
    ) -> dict[str, Any]:
        duration_ms = int((time.perf_counter() - started) * 1000)
        completed_at = datetime.now(timezone.utc).isoformat()
        return {
            "id": job_id,
            "job_id": job_id,
            "url": req.url,
            "domain": domain,
            "depth": req.depth,
            "scan_status": "failed",
            "created_at": created_at,
            "completed_at": completed_at,
            "duration_ms": duration_ms,
            "summary": {
                "domain": domain,
                "url": req.url,
                "final_url": req.url,
                "http_status": None,
                "http_version": None,
                "title": None,
                "duration_ms": duration_ms,
                "technology_count": 0,
                "security_score": 0,
                "security_grade": "F",
                "challenge_detected": [],
                "bypass_requested": req.use_stealth,
                "bypass_attempted": False,
                "bypass_succeeded": None,
                "bypass_note": None,
                "cart_probe_status": "not_run",
                "pages_crawled": 0,
                "unmatched_domains_count": 0,
            },
            "technologies": [],
            "technologies_by_group": {},
            "unmatched_signals": {
                "unmatched_third_party_domains": [],
                "interesting_headers": [],
                "interesting_cookies": [],
            },
            "dns": None,
            "tls": None,
            "security_headers": {"headers": {}, "present_count": 0, "total_checked": 6, "score": 0, "grade": "F"},
            "redirect_chain": [],
            "response_headers": {},
            "cookies": [],
            "robots_txt": None,
            "sitemap_xml": None,
            "security_txt": None,
            "favicon": None,
            "probes": [],
            "crawled_pages": [],
            "cart_probe_result": {
                "status": "not_run",
                "reason": reason,
                "product_url": None,
                "cart_url": None,
                "checkout_url": None,
                "hard_stop_triggered": False,
                "signals_captured": {},
                "steps": [],
                "screenshots": [],
            },
            "network_requests": [],
            "screenshots": [],
            "challenge_detected": [],
            "bypass_attempted": False,
            "bypass_succeeded": None,
            "bypass_note": None,
            "tier_errors": {"fatal": sanitize_text(reason, 300)},
            "warnings": [],
            "raw": None,
        }


_BLOCKING_CHALLENGE_KEYWORDS = (
    "cloudflare js challenge",
    "datadome",
    "akamai bot manager",
    "perimeterx / human",
    "imperva / incapsula",
    "sucuri waf",
    "aws waf",
    "kasada",
)


_INTERSTITIAL_MARKERS = (
    "just a moment",
    "attention required",
    "captcha-delivery",
    "press & hold",
    "_incapsula_resource",
    "_sec/verify",
    "sucuri website firewall",
    "cf_chl_opt",
)


def _has_blocking_challenge(
    challenges: list[str],
    status_code: int | None,
    html: str,
) -> bool:
    """Distinguish blocking WAF/interstitial challenges from passive embedded CAPTCHAs/sensors."""
    if not challenges:
        return False
    html_low = (html or "").lower()
    if (
        status_code == 200
        and len(html_low) >= 15_000
        and not any(m in html_low for m in _INTERSTITIAL_MARKERS)
    ):
        return False
    low_challenges = [c.lower() for c in challenges]
    if any(k in lc for lc in low_challenges for k in _BLOCKING_CHALLENGE_KEYWORDS):
        return True
    if status_code in {403, 429, 503}:
        return True
    return len(html_low) < 4000


def _summarize_page(page: dict[str, Any]) -> dict[str, Any]:
    return {
        "url": page.get("url", ""),
        "final_url": page.get("final_url"),
        "label": page.get("label", "page"),
        "status_code": page.get("status_code"),
        "title": page.get("title"),
        "error": page.get("error"),
        "scripts_count": len(page.get("script_srcs") or []),
        "iframes_count": len(page.get("iframes") or []),
        "network_requests_count": len(page.get("network_requests") or []),
        "challenge_detected": page.get("challenge_detected") or [],
        "duration_ms": int(page.get("duration_ms") or 0),
    }


def _dedupe_network_requests(items: list[dict[str, Any]], limit: int = 300) -> list[dict[str, Any]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        key = (str(item.get("method") or "GET"), str(item.get("url") or ""))
        if key in seen or not key[1]:
            continue
        seen.add(key)
        out.append(item)
        if len(out) >= limit:
            break
    return out


def _dedupe_screenshots(items: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[str] = set()
    out: list[dict[str, str]] = []
    for item in items:
        fn = item.get("filename", "")
        if fn and fn not in seen:
            seen.add(fn)
            out.append(item)
    return out
