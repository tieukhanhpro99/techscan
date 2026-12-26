from __future__ import annotations

import json
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.models import DISPLAY_CATEGORIES
from app.security import sanitize_text

# Mapping common Wappalyzer category IDs / names to our 9 UI display groups.
_WA_CAT_ID_TO_NAME: dict[int, str] = {
    1: "CMS", 2: "Message boards", 3: "Database managers", 4: "Documentation",
    5: "Widgets", 6: "Ecommerce", 7: "Photo galleries", 8: "Wikis",
    9: "Hosting panels", 10: "Analytics", 11: "Blogs", 12: "JavaScript frameworks",
    13: "Issue trackers", 14: "Video players", 15: "Comment systems", 16: "Security",
    17: "Font scripts", 18: "Web frameworks", 19: "Miscellaneous", 20: "Editors",
    21: "LMS", 22: "Web servers", 23: "Caching", 24: "Operating systems",
    25: "JavaScript graphics", 26: "Mobile frameworks", 27: "Programming languages",
    28: "Databases", 29: "Search engines", 30: "Webmail", 31: "CDN",
    32: "Marketing automation", 33: "Advertising", 34: "Databases", 35: "Maps",
    36: "Advertising", 37: "Network devices", 38: "Media servers", 39: "Webcams",
    41: "Payment processors", 42: "Tag managers", 44: "CI", 45: "Control systems",
    46: "Remote access", 47: "Development", 48: "Network storage", 49: "Feed readers",
    50: "DMS", 51: "Page builders", 52: "Live chat", 53: "CRM", 54: "SEO",
    55: "Accounting", 56: "Cryptominers", 57: "Static site generators", 58: "User onboarding",
    59: "JavaScript libraries", 60: "Containers", 62: "PaaS", 63: "IaaS",
    64: "Reverse proxies", 65: "Load balancers", 66: "UI frameworks", 67: "Cookie compliance",
    68: "Accessibility", 69: "Authentication", 70: "SSL/TLS certificate authorities",
    71: "Affiliate programs", 72: "Appointment scheduling", 73: "Surveys",
    74: "A/B Testing", 75: "Email", 76: "Personalization", 77: "Retargeting",
    78: "RUM", 79: "Geolocation", 80: "WordPress themes", 81: "Shopify apps",
    82: "Form builders", 83: "Browser fingerprinting", 84: "Loyalty & rewards",
    85: "Feature management", 86: "Segmentation", 87: "WordPress plugins",
    88: "Hosting", 89: "Translation", 90: "Reviews", 91: "Buy now pay later",
    92: "Performance", 93: "Reservations & delivery", 94: "Referral marketing",
    95: "Digital asset management", 96: "Content curation", 97: "Customer data platform",
    98: "Cart abandonment", 99: "Shipping carriers", 100: "Shopify themes",
    101: "Recruitment & staffing", 102: "Returns", 103: "Livestreaming",
    104: "Ticket booking", 105: "Augmented reality", 106: "Cross border ecommerce",
    107: "Fulfillment", 108: "Ecommerce frontends", 109: "Domain parking",
    110: "Form builders", 111: "Fundraising & donations",
}

_GENERIC_HEADERS = {
    "content-type", "content-length", "content-encoding", "date", "connection",
    "keep-alive", "transfer-encoding", "cache-control", "expires", "pragma",
    "etag", "last-modified", "vary", "accept-ranges", "age", "location",
    "content-security-policy", "strict-transport-security", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
    "set-cookie", "access-control-allow-origin", "access-control-allow-methods",
    "access-control-allow-headers", "access-control-allow-credentials",
    "cross-origin-opener-policy", "cross-origin-embedder-policy",
    "cross-origin-resource-policy", "alt-svc", "strict-transport-security",
    "content-language", "content-disposition", "timing-allow-origin",
    "nel", "report-to", "reporting-endpoints", "origin-agent-cluster",
    "upgrade", "status", ":status",
}


def map_display_group(categories: list[str]) -> str:
    joined = " ".join(categories).lower()
    if any(k in joined for k in ("anti-bot", "captcha", "fingerprinting", "bot")):
        return "Anti-bot & CAPTCHA"
    if any(k in joined for k in ("payment", "buy now pay later")):
        return "Payment Providers"
    if any(k in joined for k in ("cdn", "waf", "reverse prox", "load balanc", "security")):
        return "CDN / WAF"
    if any(k in joined for k in ("cms", "e-commerce", "ecommerce", "blog", "wiki", "page builder")):
        return "CMS & E-commerce"
    if any(k in joined for k in ("analytics", "chat", "tag manager", "crm", "marketing", "retargeting", "rum", "support", "segmentation", "customer data")):
        return "Analytics & Chat"
    if any(k in joined for k in ("dns", "hosting", "email", "paas", "iaas", "webmail", "cloud")):
        return "DNS / Hosting / Email"
    if any(k in joined for k in ("javascript", "ui framework", "frontend", "static site", "font")):
        return "Frontend"
    if any(k in joined for k in ("web framework", "web server", "programming language", "backend", "database", "caching", "operating system")):
        return "Backend & Server"
    return "Other"


@dataclass(slots=True)
class CompiledPattern:
    raw: str
    regex: re.Pattern[str] | None
    version_template: str | None = None
    confidence: int = 100


def parse_pattern(raw: str | None, default_confidence: int = 100) -> CompiledPattern:
    if raw is None or raw == "":
        return CompiledPattern(raw="", regex=None, confidence=default_confidence)
    parts = str(raw).split(r"\;")
    expr = parts[0]
    version_tpl = None
    conf = default_confidence
    for directive in parts[1:]:
        if directive.startswith("version:"):
            version_tpl = directive.split(":", 1)[1].strip()
        elif directive.startswith("confidence:"):
            try:
                conf = max(0, min(100, int(directive.split(":", 1)[1].strip())))
            except ValueError:
                pass
    if not expr:
        return CompiledPattern(raw="", regex=None, version_template=version_tpl, confidence=conf)
    try:
        compiled = re.compile(expr, re.IGNORECASE)
    except re.error as exc:
        logging.getLogger(__name__).warning("Invalid rule regex %r: %s", expr[:80], exc)
        return CompiledPattern(raw=str(raw), regex=None, version_template=version_tpl, confidence=conf)
    return CompiledPattern(raw=str(raw), regex=compiled, version_template=version_tpl, confidence=conf)


def _extract_version(pattern: CompiledPattern, match: re.Match[str] | None) -> str | None:
    if not pattern.version_template or match is None:
        return None
    tpl = pattern.version_template
    # Handle simple Wappalyzer ternary like \1?\1:
    if "?" in tpl and ":" in tpl:
        cond_part, branches = tpl.split("?", 1)
        true_part, false_part = branches.split(":", 1)
        cond_val = _sub_backrefs(cond_part, match)
        result = _sub_backrefs(true_part if cond_val else false_part, match)
    else:
        result = _sub_backrefs(tpl, match)
    result = result.strip()
    if result and len(result) <= 40:
        return result
    return None


def _sub_backrefs(template: str, match: re.Match[str]) -> str:
    def _repl(m: re.Match[str]) -> str:
        idx = int(m.group(1))
        if idx <= len(match.groups()) and match.group(idx) is not None:
            return match.group(idx)
        return ""
    return re.sub(r"\\(\d+)", _repl, template)


def _as_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(v) for v in val]
    return [str(val)]


def _as_dict_patterns(val: Any) -> dict[str, list[CompiledPattern]]:
    if not isinstance(val, dict):
        return {}
    out: dict[str, list[CompiledPattern]] = {}
    for k, v in val.items():
        patterns = [parse_pattern(p) for p in _as_list(v)]
        out[str(k).lower()] = patterns
    return out


@dataclass
class CompiledDomRule:
    selector: str
    attr_patterns: dict[str, list[CompiledPattern]] = field(default_factory=dict)
    prop_patterns: dict[str, list[CompiledPattern]] = field(default_factory=dict)
    text_patterns: list[CompiledPattern] = field(default_factory=list)
    has_exists: bool = False
    presence_confidence: int = 100


@dataclass
class CompiledRule:
    name: str
    categories: list[str]
    display_group: str
    source: str  # "community" | "custom" | "merged"
    headers: dict[str, list[CompiledPattern]] = field(default_factory=dict)
    cookies: dict[str, list[CompiledPattern]] = field(default_factory=dict)
    cookie_name_regexes: dict[str, re.Pattern[str] | None] = field(default_factory=dict)
    meta: dict[str, list[CompiledPattern]] = field(default_factory=dict)
    js: dict[str, list[CompiledPattern]] = field(default_factory=dict)
    dns: dict[str, list[CompiledPattern]] = field(default_factory=dict)
    html: list[CompiledPattern] = field(default_factory=list)
    script_src: list[CompiledPattern] = field(default_factory=list)
    inline_scripts: list[CompiledPattern] = field(default_factory=list)
    bundle: list[CompiledPattern] = field(default_factory=list)
    favicon_hashes: set[int] = field(default_factory=set)
    css: list[CompiledPattern] = field(default_factory=list)
    url: list[CompiledPattern] = field(default_factory=list)
    network: list[CompiledPattern] = field(default_factory=list)
    iframe: list[CompiledPattern] = field(default_factory=list)
    robots: list[CompiledPattern] = field(default_factory=list)
    cert_issuer: list[CompiledPattern] = field(default_factory=list)
    probe: list[CompiledPattern] = field(default_factory=list)
    dom: list[CompiledDomRule] = field(default_factory=list)
    implies: list[str] = field(default_factory=list)
    implies_confidence: dict[str, int] = field(default_factory=dict)
    excludes: list[str] = field(default_factory=list)


def _normalize_categories(spec: dict[str, Any], cat_lookup: dict[str, str]) -> list[str]:
    if "categories" in spec and isinstance(spec["categories"], list):
        return [str(c) for c in spec["categories"] if str(c).strip()]
    cats = spec.get("cats") or []
    result: list[str] = []
    for item in cats:
        if isinstance(item, int):
            result.append(cat_lookup.get(str(item), _WA_CAT_ID_TO_NAME.get(item, f"Category {item}")))
        else:
            s = str(item)
            result.append(cat_lookup.get(s, s))
    return result or ["Other"]


def _compile_dom(val: Any) -> list[CompiledDomRule]:
    out: list[CompiledDomRule] = []
    if isinstance(val, dict):
        for selector, sub in val.items():
            if isinstance(sub, dict):
                attrs = sub.get("attributes") if isinstance(sub.get("attributes"), dict) else {}
                props = sub.get("properties") if isinstance(sub.get("properties"), dict) else {}
                attr_pats = {
                    str(k).lower(): [parse_pattern(p) for p in _as_list(v)] for k, v in attrs.items()
                }
                prop_pats = {
                    str(k): [parse_pattern(p) for p in _as_list(v)] for k, v in props.items()
                }
                text_pats = [parse_pattern(p) for p in _as_list(sub.get("text"))] if sub.get("text") else []
                has_exists = "exists" in sub
                out.append(
                    CompiledDomRule(
                        selector=str(selector),
                        attr_patterns=attr_pats,
                        prop_patterns=prop_pats,
                        text_patterns=text_pats,
                        has_exists=has_exists,
                    )
                )
            else:
                out.append(
                    CompiledDomRule(
                        selector=str(selector),
                        text_patterns=[parse_pattern(p) for p in _as_list(sub)],
                        has_exists=True,
                    )
                )
    elif isinstance(val, list):
        for item in val:
            if isinstance(item, dict) and "selector" in item:
                sub = {k: v for k, v in item.items() if k != "selector"}
                out.extend(_compile_dom({item["selector"]: sub}))
    return out


def _parse_implies(raw_list: list[str]) -> tuple[list[str], dict[str, int]]:
    names: list[str] = []
    confs: dict[str, int] = {}
    for raw in raw_list:
        parts = raw.split(r"\;")
        nm = parts[0].strip()
        if not nm:
            continue
        names.append(nm)
        for directive in parts[1:]:
            if directive.startswith("confidence:"):
                try:
                    confs[nm] = max(0, min(100, int(directive.split(":", 1)[1].strip())))
                except ValueError:
                    pass
    return names, confs


def _compile_rule(name: str, spec: dict[str, Any], source: str, cat_lookup: dict[str, str]) -> CompiledRule:
    categories = _normalize_categories(spec, cat_lookup)
    js_raw = spec.get("js") or {}
    js_compiled: dict[str, list[CompiledPattern]] = {}
    if isinstance(js_raw, dict):
        for path, val in js_raw.items():
            # Preserve exact casing of JS global paths
            js_compiled[str(path)] = [parse_pattern(p) for p in _as_list(val)]

    dns_raw = spec.get("dns") or {}
    dns_compiled: dict[str, list[CompiledPattern]] = {}
    if isinstance(dns_raw, dict):
        for rtype, val in dns_raw.items():
            dns_compiled[str(rtype).upper()] = [parse_pattern(p) for p in _as_list(val)]

    script_srcs = _as_list(spec.get("scriptSrc"))
    inline_scripts = _as_list(spec.get("scripts"))
    cookies_compiled = _as_dict_patterns(spec.get("cookies"))
    cookie_name_regexes: dict[str, re.Pattern[str] | None] = {}
    for cname_pat in cookies_compiled:
        if any(ch in cname_pat for ch in "[]()^$*+?|\\"):
            try:
                cookie_name_regexes[cname_pat] = re.compile(cname_pat, re.IGNORECASE)
            except re.error as exc:
                logging.getLogger(__name__).warning(
                    "Invalid cookie name regex %r in rule %r: %s", cname_pat[:80], name, exc
                )
                cookie_name_regexes[cname_pat] = None

    implies_raw, implies_conf = _parse_implies(_as_list(spec.get("implies")))
    excludes_raw = [p.split(r"\;")[0].strip() for p in _as_list(spec.get("excludes")) if p.strip()]

    favicon_raw = spec.get("faviconHash") or []
    favicon_hashes: set[int] = set()
    for fv in (favicon_raw if isinstance(favicon_raw, list) else [favicon_raw]):
        try:
            favicon_hashes.add(int(fv))
        except (TypeError, ValueError):
            pass

    return CompiledRule(
        name=name,
        categories=categories,
        display_group=map_display_group(categories),
        source=source,
        headers=_as_dict_patterns(spec.get("headers")),
        cookies=cookies_compiled,
        cookie_name_regexes=cookie_name_regexes,
        meta=_as_dict_patterns(spec.get("meta")),
        js=js_compiled,
        dns=dns_compiled,
        html=[parse_pattern(p) for p in _as_list(spec.get("html"))],
        script_src=[parse_pattern(p) for p in script_srcs],
        inline_scripts=[parse_pattern(p) for p in inline_scripts],
        bundle=[parse_pattern(p) for p in _as_list(spec.get("bundle"))],
        favicon_hashes=favicon_hashes,
        css=[parse_pattern(p) for p in _as_list(spec.get("css"))],
        url=[parse_pattern(p) for p in _as_list(spec.get("url"))],
        network=[parse_pattern(p) for p in _as_list(spec.get("network"))],
        iframe=[parse_pattern(p) for p in _as_list(spec.get("iframe"))],
        robots=[parse_pattern(p) for p in _as_list(spec.get("robots"))],
        cert_issuer=[parse_pattern(p) for p in _as_list(spec.get("certIssuer"))],
        probe=[parse_pattern(p) for p in _as_list(spec.get("probe"))],
        dom=_compile_dom(spec.get("dom")),
        implies=implies_raw,
        implies_confidence=implies_conf,
        excludes=excludes_raw,
    )


def _merge_rule_specs(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in override.items():
        if key in {"headers", "cookies", "meta", "js", "dns", "dom"} and isinstance(val, dict):
            existing = dict(merged.get(key) or {}) if isinstance(merged.get(key), dict) else {}
            existing.update(val)
            merged[key] = existing
        elif key in {"html", "scriptSrc", "scripts", "bundle", "css", "url", "network", "iframe", "robots", "certIssuer", "probe", "implies", "excludes"}:
            prev = _as_list(merged.get(key))
            cur = _as_list(val)
            merged[key] = list(dict.fromkeys([*prev, *cur]))
        elif key == "faviconHash":
            prev_h = merged.get(key) or []
            if not isinstance(prev_h, list):
                prev_h = [prev_h]
            cur_h = val if isinstance(val, list) else [val]
            merged[key] = list(dict.fromkeys([*prev_h, *cur_h]))
        else:
            merged[key] = val
    return merged


def _build_match_check(pattern: CompiledPattern, value: str) -> tuple[bool, str | None, int]:
    if pattern.regex is None:
        # Empty pattern means key presence alone is enough
        return (pattern.raw == "", None, pattern.confidence)
    m = pattern.regex.search(value)
    if not m:
        return False, None, 0
    return True, _extract_version(pattern, m), pattern.confidence


class RuleEngine:
    def __init__(self) -> None:
        self.rules: dict[str, CompiledRule] = {}
        self.community_count = 0
        self.custom_count = 0
        self.merged_count = 0
        self.last_synced_at: str | None = None

    def load(self, rules_dir: Path) -> None:
        community_dir = rules_dir / "community"
        custom_dir = rules_dir / "custom"
        cat_lookup: dict[str, str] = {}

        cat_file = community_dir / "_categories.json"
        if cat_file.exists():
            try:
                raw_cats = json.loads(cat_file.read_text(encoding="utf-8"))
                for cid, info in raw_cats.items():
                    if isinstance(info, dict) and info.get("name"):
                        cat_lookup[str(cid)] = str(info["name"])
                    elif isinstance(info, str):
                        cat_lookup[str(cid)] = info
            except Exception:
                pass

        meta_file = community_dir / "_sync_meta.json"
        new_last_synced_at: str | None = None
        if meta_file.exists():
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                new_last_synced_at = meta.get("synced_at")
            except Exception:
                pass

        raw_specs: dict[str, dict[str, Any]] = {}
        sources: dict[str, str] = {}
        community_names: set[str] = set()
        custom_names: set[str] = set()

        # Layer 1: Community rules (seed.json + webappanalyzer.json + any other *.json)
        if community_dir.exists():
            for path in sorted(community_dir.glob("*.json")):
                if path.name.startswith("_"):
                    continue
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if not isinstance(data, dict):
                    continue
                for name, spec in data.items():
                    if not isinstance(spec, dict) or not str(name).strip():
                        continue
                    # Support legacy flat format {"category":"...","npm":[...]} gracefully
                    if "category" in spec and "categories" not in spec and "cats" not in spec:
                        spec = {**spec, "categories": [spec["category"]]}
                    if name in raw_specs:
                        raw_specs[name] = _merge_rule_specs(raw_specs[name], spec)
                    else:
                        raw_specs[name] = dict(spec)
                    sources[name] = "community"
                    community_names.add(name)

        # Layer 2: Custom overlay rules (never overwritten by sync_rules.py)
        if custom_dir.exists():
            for path in sorted(custom_dir.glob("*.json")):
                if path.name.startswith("_"):
                    continue
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if not isinstance(data, dict):
                    continue
                for name, spec in data.items():
                    if not isinstance(spec, dict) or not str(name).strip():
                        continue
                    if "category" in spec and "categories" not in spec and "cats" not in spec:
                        spec = {**spec, "categories": [spec["category"]]}
                    if name in raw_specs:
                        raw_specs[name] = _merge_rule_specs(raw_specs[name], spec)
                        sources[name] = "merged"
                    else:
                        raw_specs[name] = dict(spec)
                        sources[name] = "custom"
                    custom_names.add(name)

        compiled: dict[str, CompiledRule] = {}
        for name, spec in raw_specs.items():
            compiled[name] = _compile_rule(name, spec, sources[name], cat_lookup)

        # Atomic reference swap so concurrent readers never see half-loaded state.
        new_community_count = len(community_names)
        new_custom_count = len(custom_names)
        new_merged_count = sum(1 for r in compiled.values() if r.source == "merged")
        self.rules = compiled
        self.community_count = new_community_count
        self.custom_count = new_custom_count
        self.merged_count = new_merged_count
        self.last_synced_at = new_last_synced_at

    def summary(self) -> dict[str, int]:
        return {
            "community_count": self.community_count,
            "custom_count": self.custom_count,
            "merged_count": self.merged_count,
            "total_count": len(self.rules),
        }

    def get_js_probe_paths(self, limit: int = 3500) -> list[str]:
        """Return exact JS global paths from loaded rules (custom/merged prioritized)."""
        ordered_rules = sorted(
            self.rules.values(),
            key=lambda r: (0 if r.source in {"custom", "merged"} else 1, r.name.lower()),
        )
        paths: list[str] = []
        seen: set[str] = set()
        # Skip unsafe/generic built-ins as standalone probes
        banned_exact = {
            "window", "document", "navigator", "localStorage", "sessionStorage",
            "location", "history", "screen", "performance", "crypto", "fetch",
            "Object", "Array", "String", "Number", "Boolean", "JSON", "Math",
            "Promise", "Date", "RegExp", "Error", "Map", "Set", "Symbol",
            "Intl", "URL", "Headers", "Request", "Response", "Element",
        }
        for rule in ordered_rules:
            for jpath in rule.js.keys():
                cleaned = jpath.strip()
                if not cleaned or len(cleaned) > 100 or cleaned in seen or cleaned in banned_exact:
                    continue
                # Only allow safe identifier chains like foo.bar.baz or $nuxt
                if not re.fullmatch(r"[A-Za-z0-9_$-]+(?:\.[A-Za-z0-9_$-]+)*", cleaned):
                    continue
                seen.add(cleaned)
                paths.append(cleaned)
                if len(paths) >= limit:
                    return paths
        return paths

    def get_dom_property_rules(self, limit: int = 250) -> list[dict[str, Any]]:
        """Return DOM selector + JS property checks so Playwright evaluates them accurately."""
        out: list[dict[str, Any]] = []
        seen: set[tuple[str, tuple[str, ...]]] = set()
        ordered_rules = sorted(
            self.rules.values(),
            key=lambda r: (0 if r.source in {"custom", "merged"} else 1, r.name.lower()),
        )
        for rule in ordered_rules:
            for dr in rule.dom:
                if not dr.prop_patterns:
                    continue
                prop_names = tuple(sorted(dr.prop_patterns.keys()))
                key = (dr.selector, prop_names)
                if key in seen:
                    continue
                seen.add(key)
                out.append({"selector": dr.selector, "props": list(prop_names)})
                if len(out) >= limit:
                    return out
        return out

    def catalog_view(self, search: str = "", source: str | None = None, limit: int = 500) -> dict[str, Any]:
        cat_counts: dict[str, int] = defaultdict(int)
        items: list[dict[str, Any]] = []
        q = search.strip().lower()
        for rule in sorted(self.rules.values(), key=lambda r: r.name.lower()):
            cat_counts[rule.display_group] += 1
            if source and rule.source != source:
                continue
            if q and q not in rule.name.lower() and q not in rule.display_group.lower():
                continue
            if len(items) < limit:
                items.append(
                    {
                        "name": rule.name,
                        "categories": rule.categories,
                        "display_group": rule.display_group,
                        "source": rule.source,
                        "signals_count": (
                            len(rule.headers) + len(rule.cookies) + len(rule.meta) + len(rule.js)
                            + len(rule.dns) + len(rule.html) + len(rule.script_src) + len(rule.css)
                            + len(rule.url) + len(rule.network) + len(rule.iframe) + len(rule.robots)
                            + len(rule.cert_issuer) + len(rule.probe) + len(rule.dom)
                        ),
                    }
                )
        return {
            **self.summary(),
            "categories": dict(sorted(cat_counts.items())),
            "rules": items,
            "last_synced_at": self.last_synced_at,
        }

    def analyze(self, signals: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """
        Evaluate multi-tier collected signals against all loaded rules.

        Expected `signals` keys (all optional):
        - root_url: str
        - dns_records: dict[str, list[str]]
        - cert_issuer: str
        - robots_txt: str
        - probes: list[dict]  (path, found, status_code)
        - pages: list[dict]   (url, headers, cookies, html, meta, script_srcs, stylesheets,
                               iframes, network_requests, js_globals, tier)
        """
        root_url = str(signals.get("root_url") or "")
        root_host = _extract_base_host(root_url)
        dns_records: dict[str, list[str]] = signals.get("dns_records") or {}
        cert_issuer = str(signals.get("cert_issuer") or "")
        robots_txt = str(signals.get("robots_txt") or "")
        probes: list[dict[str, Any]] = signals.get("probes") or []
        pages: list[dict[str, Any]] = signals.get("pages") or []
        csp_domains: list[dict[str, str]] = signals.get("csp_domains") or []
        favicon_mmh3: int | None = signals.get("favicon_mmh3")
        js_bundles: list[dict[str, str]] = signals.get("js_bundles") or []

        detected: dict[str, dict[str, Any]] = {}
        csp_candidates: dict[str, dict[str, Any]] = {}
        matched_headers: set[str] = set()
        matched_cookies: set[str] = set()
        matched_domains: set[str] = set()
        # Track evidence dedup keys -> evidence dict so site-wide repeats collapse with seen_on_pages.
        ev_index: dict[str, dict[tuple[int, str, str], dict[str, Any]]] = defaultdict(dict)
        ev_pages: dict[str, dict[tuple[int, str, str], set[str]]] = defaultdict(lambda: defaultdict(set))

        def record_match(
            rule: CompiledRule,
            tier: int,
            signal_type: str,
            value_snippet: str,
            page_url: str,
            pattern_raw: str | None = None,
            version: str | None = None,
            confidence: int = 100,
            direct: bool = True,
        ) -> None:
            entry = detected.get(rule.name)
            if entry is None:
                entry = {
                    "name": rule.name,
                    "categories": rule.categories,
                    "display_group": rule.display_group,
                    "version": None,
                    "confidence": 0,
                    "rule_source": rule.source,
                    "implied_by": [],
                    "evidence": [],
                }
                detected[rule.name] = entry

            entry["confidence"] = min(100, max(entry["confidence"], confidence))
            if version:
                entry["version"] = sanitize_text(version, 40)
            host = _extract_base_host(str(value_snippet))
            if host and "://" in str(value_snippet):
                matched_domains.add(host)

            clean_snippet = sanitize_text(value_snippet, 160)
            ev_key = (tier, signal_type, clean_snippet)
            existing = ev_index[rule.name].get(ev_key)
            if existing is not None:
                ev_pages[rule.name][ev_key].add(page_url or root_url)
                existing["seen_on_pages"] = len(ev_pages[rule.name][ev_key])
                return

            if len(entry["evidence"]) < 10:
                ev_obj = {
                    "tier": tier,
                    "signal_type": signal_type,
                    "pattern": sanitize_text(pattern_raw, 140) if pattern_raw else None,
                    "value_snippet": clean_snippet,
                    "page_url": page_url,
                    "direct": direct,
                    "confidence": confidence,
                    "seen_on_pages": 1,
                }
                ev_index[rule.name][ev_key] = ev_obj
                ev_pages[rule.name][ev_key].add(page_url or root_url)
                entry["evidence"].append(ev_obj)

        # Precompute lower-cased probe URLs that returned found=True
        found_probes = [p for p in probes if p.get("found")]

        for rule in self.rules.values():
            # Tier 1: DNS records (with boundary check on verification tokens)
            if rule.dns and dns_records:
                for rtype, pats in rule.dns.items():
                    for val in dns_records.get(rtype, []):
                        for pat in pats:
                            ok, ver, conf = _build_match_check(pat, val)
                            if not ok:
                                continue
                            if rtype == "TXT" and pat.regex is not None:
                                m = pat.regex.search(val)
                                if m and ("verification" in pat.raw.lower() or pat.raw.endswith("=")):
                                    # Reject substring collisions like box-domain-verification inside dropbox-domain-verification
                                    if m.start() > 0 and re.match(r"[A-Za-z0-9-]", val[m.start() - 1]):
                                        continue
                            sig_label = "dns:TXT (verification)" if (
                                rtype == "TXT" and ("verification" in val.lower() or "verification" in pat.raw.lower())
                            ) else f"dns:{rtype}"
                            use_conf = min(conf, 70) if sig_label == "dns:TXT (verification)" else conf
                            record_match(rule, 1, sig_label, val, root_url, pat.raw, ver, use_conf)

            # Tier 1: TLS certificate issuer
            if rule.cert_issuer and cert_issuer:
                for pat in rule.cert_issuer:
                    ok, ver, conf = _build_match_check(pat, cert_issuer)
                    if ok:
                        record_match(rule, 1, "certIssuer", cert_issuer, root_url, pat.raw, ver, conf)

            # Tier 2: Favicon MMH3 hash match (Shodan-compatible)
            if rule.favicon_hashes and favicon_mmh3 is not None:
                if int(favicon_mmh3) in rule.favicon_hashes:
                    record_match(
                        rule, 2, "favicon_mmh3", f"mmh3:{favicon_mmh3}", root_url,
                        str(favicon_mmh3), None, 90,
                    )

            # Tier 2: CSP declared third-party domains (STRICT PRECISION MODE:
            # store as separate candidates ONLY — never pollute primary technologies[])
            if csp_domains and (rule.network or rule.script_src or rule.iframe):
                domain_pats = [*rule.network, *rule.script_src, *rule.iframe]
                for csp_entry in csp_domains:
                    csp_url = csp_entry.get("url") or csp_entry.get("domain") or ""
                    if not csp_url:
                        continue
                    for pat in domain_pats:
                        if pat.regex is None:
                            continue
                        ok, _ver, _conf = _build_match_check(pat, csp_url)
                        if ok:
                            cand = csp_candidates.get(rule.name)
                            snip = sanitize_text(
                                f"{csp_entry.get('directive', 'csp')}: {csp_entry.get('domain', csp_url)}",
                                160,
                            )
                            if cand is None:
                                cand = {
                                    "name": rule.name,
                                    "display_group": rule.display_group,
                                    "categories": rule.categories,
                                    "reason": "CSP whitelist only (not observed live)",
                                    "signal_type": "csp_domain",
                                    "confidence": 45,
                                    "evidence": [],
                                }
                                csp_candidates[rule.name] = cand
                            if len(cand["evidence"]) < 5 and not any(
                                e["value_snippet"] == snip for e in cand["evidence"]
                            ):
                                cand["evidence"].append(
                                    {
                                        "tier": 2,
                                        "signal_type": "csp_domain",
                                        "pattern": sanitize_text(pat.raw, 140) if pat.raw else None,
                                        "value_snippet": snip,
                                        "page_url": root_url,
                                        "direct": False,
                                        "confidence": 45,
                                        "seen_on_pages": 1,
                                    }
                                )
                            break

            # Tier 2: robots.txt
            if rule.robots and robots_txt:
                for pat in rule.robots:
                    ok, ver, conf = _build_match_check(pat, robots_txt)
                    if ok:
                        m = pat.regex.search(robots_txt) if pat.regex else None
                        snippet = m.group(0) if m else (pat.raw or "robots.txt")
                        record_match(rule, 2, "robots.txt", snippet, root_url, pat.raw, ver, conf)

            # Tier 2: Read-only probes
            if rule.probe and found_probes:
                for pr in found_probes:
                    path = str(pr.get("path") or "")
                    for pat in rule.probe:
                        ok, ver, conf = _build_match_check(pat, path)
                        if ok:
                            record_match(
                                rule, 2, "probe", f"{path} (HTTP {pr.get('status_code')})",
                                str(pr.get("url") or root_url), pat.raw, ver, min(conf, 75),
                            )

            # Tier 3/5: JS Bundle content analysis (modern SPAs / Vite / Next.js)
            if rule.bundle and js_bundles:
                for bundle in js_bundles:
                    b_url = str(bundle.get("url") or root_url)
                    b_text = str(bundle.get("content") or "")
                    if not b_text:
                        continue
                    for pat in rule.bundle:
                        ok, ver, conf = _build_match_check(pat, b_text)
                        if ok:
                            m = pat.regex.search(b_text) if pat.regex else None
                            is_pay = rule.display_group == "Payment Providers"
                            sig_type = "js_bundle (supported)" if is_pay else "js_bundle"
                            use_conf = min(conf, 75) if is_pay else min(conf, 90)
                            record_match(
                                rule, 3, sig_type,
                                m.group(0) if m else pat.raw,
                                b_url, pat.raw, ver, use_conf,
                            )
                            break

            # Per-page signals (Tier 2 HTTP root + Tier 3 browser + Tier 4 crawled/cart pages)
            for page in pages:
                is_blocked = bool(page.get("is_blocked_page"))
                # On WAF/403 block pages, NEVER evaluate app-level rules (Frontend/CMS/Payment)
                # against the block HTML or URL — only edge CDN/WAF and Anti-bot/CAPTCHA!
                if is_blocked and rule.display_group not in {"CDN / WAF", "Anti-bot & CAPTCHA"}:
                    continue

                page_url = str(page.get("url") or root_url)
                tier = int(page.get("tier") or 2)
                headers: dict[str, str] = {k.lower(): str(v) for k, v in (page.get("headers") or {}).items()}
                cookies: list[dict[str, Any]] = page.get("cookies") or []
                meta: dict[str, str] = {k.lower(): str(v) for k, v in (page.get("meta") or {}).items()}
                html: str = str(page.get("html") or "")
                script_srcs: list[str] = page.get("script_srcs") or []
                stylesheets: list[str] = page.get("stylesheets") or []
                iframes: list[str] = page.get("iframes") or []
                network_reqs: list[dict[str, Any]] = page.get("network_requests") or []
                js_globals: dict[str, Any] = page.get("js_globals") or {}

                # URL match (requested URL and post-redirect final URL) — skip on blocked pages
                if not is_blocked:
                    for pat in rule.url:
                        for candidate_url in {page_url, str(page.get("final_url") or "")}:
                            if not candidate_url:
                                continue
                            ok, ver, conf = _build_match_check(pat, candidate_url)
                            if ok:
                                record_match(rule, tier, "url", candidate_url, page_url, pat.raw, ver, conf)
                                break

                # Headers
                if rule.headers and headers:
                    for hname, pats in rule.headers.items():
                        if hname in headers:
                            hval = headers[hname]
                            for pat in pats:
                                ok, ver, conf = _build_match_check(pat, hval)
                                if ok:
                                    matched_headers.add(hname)
                                    snippet = f"{hname}: {hval}" if hval else hname
                                    record_match(rule, tier, "header", snippet, page_url, pat.raw, ver, conf)

                # Cookies: name may be a precompiled regex or prefix; never persist raw cookie values.
                if rule.cookies and cookies:
                    for cname_pat, pats in rule.cookies.items():
                        has_regex = cname_pat in rule.cookie_name_regexes
                        compiled_name_re = rule.cookie_name_regexes.get(cname_pat)
                        if has_regex and compiled_name_re is None:
                            continue
                        for cookie in cookies:
                            actual_name = str(cookie.get("name") or "")
                            low_name = actual_name.lower()
                            if has_regex:
                                assert compiled_name_re is not None
                                name_ok = compiled_name_re.search(actual_name) is not None
                            else:
                                name_ok = (
                                    low_name == cname_pat
                                    or (cname_pat.endswith(("_", "-")) and low_name.startswith(cname_pat))
                                    or (len(cname_pat) >= 4 and low_name.startswith(cname_pat))
                                )
                            if not name_ok:
                                continue
                            cval = str(cookie.get("value") or "")
                            matched_this_cookie = False
                            for pat in pats:
                                if pat.regex is None:
                                    # Empty pattern = presence-only match.
                                    if pat.raw == "":
                                        matched_cookies.add(low_name)
                                        record_match(rule, tier, "cookie", actual_name, page_url, cname_pat, None, 90)
                                        matched_this_cookie = True
                                    continue
                                ok, ver, conf = _build_match_check(pat, cval)
                                if ok:
                                    matched_cookies.add(low_name)
                                    record_match(
                                        rule,
                                        tier,
                                        "cookie",
                                        f"{actual_name} (value matched)",
                                        page_url,
                                        pat.raw,
                                        ver,
                                        conf,
                                    )
                                    matched_this_cookie = True
                            if matched_this_cookie:
                                break

                # Meta tags
                if rule.meta and meta:
                    for mname, pats in rule.meta.items():
                        if mname in meta:
                            mval = meta[mname]
                            for pat in pats:
                                ok, ver, conf = _build_match_check(pat, mval)
                                if ok:
                                    record_match(rule, tier, "meta", f"{mname}={mval}", page_url, pat.raw, ver, conf)

                # Script sources
                if rule.script_src and script_srcs:
                    for src in script_srcs:
                        for pat in rule.script_src:
                            ok, ver, conf = _build_match_check(pat, src)
                            if ok:
                                matched_domains.add(_extract_base_host(src))
                                record_match(rule, tier, "scriptSrc", src, page_url, pat.raw, ver, conf)

                # Stylesheets + CSS Custom Property prefixes (--tw-, --bs-, --chakra-, ...)
                css_var_prefixes: list[str] = page.get("css_var_prefixes") or []
                if rule.css and (stylesheets or css_var_prefixes):
                    for css_url in stylesheets:
                        for pat in rule.css:
                            ok, ver, conf = _build_match_check(pat, css_url)
                            if ok:
                                matched_domains.add(_extract_base_host(css_url))
                                record_match(rule, tier, "css", css_url, page_url, pat.raw, ver, conf)
                    for prefix in css_var_prefixes:
                        for pat in rule.css:
                            ok, ver, conf = _build_match_check(pat, prefix)
                            if ok:
                                record_match(rule, tier, "css_var", f"CSS var {prefix}", page_url, pat.raw, ver, min(conf, 90))

                # Iframes
                if rule.iframe and iframes:
                    for if_url in iframes:
                        for pat in rule.iframe:
                            ok, ver, conf = _build_match_check(pat, if_url)
                            if ok:
                                matched_domains.add(_extract_base_host(if_url))
                                record_match(rule, tier, "iframe", if_url, page_url, pat.raw, ver, conf)

                # Network requests
                if rule.network and network_reqs:
                    for req in network_reqs:
                        rurl = str(req.get("url") or "")
                        if not rurl:
                            continue
                        for pat in rule.network:
                            ok, ver, conf = _build_match_check(pat, rurl)
                            if ok:
                                matched_domains.add(_extract_base_host(rurl))
                                record_match(rule, tier, "network", rurl, page_url, pat.raw, ver, conf)
                                break

                # JS globals: STRICT exact path match (NO base-key fallback to avoid
                # sessionStorage / window.jQuery / window.grecaptcha false positives!).
                if rule.js and js_globals:
                    for jpath, pats in rule.js.items():
                        if jpath not in js_globals:
                            continue
                        jval = js_globals[jpath]
                        val_str = "" if isinstance(jval, bool) else str(jval)
                        if not jval and jval is not True:
                            continue
                        for pat in pats:
                            ok, ver, conf = _build_match_check(pat, val_str)
                            if ok:
                                snippet = f"window.{jpath} = {val_str}" if val_str else f"window.{jpath}"
                                record_match(rule, tier, "js", snippet, page_url, pat.raw, ver, conf)

                # Inline scripts: match ONLY `scripts` patterns (never URL-oriented `scriptSrc`).
                inline_scripts: list[str] = page.get("inline_scripts") or []
                if rule.inline_scripts and inline_scripts:
                    joined_inline = "\n".join(str(s) for s in inline_scripts)
                    for pat in rule.inline_scripts:
                        ok, ver, conf = _build_match_check(pat, joined_inline)
                        if ok:
                            m = pat.regex.search(joined_inline) if pat.regex else None
                            record_match(rule, tier, "script", m.group(0) if m else pat.raw, page_url, pat.raw, ver, conf)

                # DOM selectors (strict attribute presence + JS DOM properties evaluation).
                if rule.dom:
                    dom_props_map: dict[str, dict[str, Any]] = page.get("dom_properties") or {}
                    for dom_rule in rule.dom:
                        # Property-only Wappalyzer DOM rules (e.g. Preact body._component / __k)
                        # MUST match real DOM properties evaluated in Playwright — never bare tags.
                        if dom_rule.prop_patterns:
                            prop_hits = dom_props_map.get(dom_rule.selector) or {}
                            if not prop_hits:
                                continue
                            for pname, ppats in dom_rule.prop_patterns.items():
                                if pname not in prop_hits:
                                    continue
                                pval = prop_hits[pname]
                                pval_str = "" if isinstance(pval, bool) else str(pval)
                                if not pval and pval is not True:
                                    continue
                                for pat in ppats:
                                    ok, ver, conf = _build_match_check(pat, pval_str)
                                    if ok:
                                        record_match(
                                            rule, tier, "dom",
                                            f"{dom_rule.selector}.{pname}" + (f"={pval_str}" if pval_str else ""),
                                            page_url, pat.raw or pname, ver, conf,
                                        )
                            continue

                        for el in _match_dom_selector(dom_rule.selector, page.get("dom_elements") or []):
                            attrs: dict[str, str] = {k.lower(): str(v) for k, v in (el.get("attrs") or {}).items()}
                            if el.get("class"):
                                attrs.setdefault("class", str(el.get("class")))
                            if el.get("id"):
                                attrs.setdefault("id", str(el.get("id")))
                            ok_all = True
                            snippet = dom_rule.selector
                            for aname, apats in dom_rule.attr_patterns.items():
                                # Require the attribute to ACTUALLY exist before matching empty pattern "".
                                if aname not in attrs:
                                    ok_all = False
                                    break
                                aval = attrs[aname]
                                if not any(_build_match_check(p, aval)[0] for p in apats):
                                    ok_all = False
                                    break
                                snippet = f"{dom_rule.selector} [{aname}={aval[:60]}]"
                            if not ok_all:
                                continue
                            if dom_rule.text_patterns:
                                text_val = str(el.get("text") or "")
                                for pat in dom_rule.text_patterns:
                                    if pat.regex is None and pat.raw == "":
                                        continue
                                    ok, ver, conf = _build_match_check(pat, text_val)
                                    if not ok:
                                        ok_all = False
                                        break
                                    record_match(rule, tier, "dom", f"{dom_rule.selector}: {text_val[:80]}", page_url, pat.raw, ver, conf)
                            elif dom_rule.attr_patterns or dom_rule.has_exists:
                                record_match(rule, tier, "dom", snippet, page_url, dom_rule.selector, None, dom_rule.presence_confidence)

                # HTML body (bounded search slice for performance)
                if rule.html and html:
                    html_slice = html[:300_000]
                    for pat in rule.html:
                        ok, ver, conf = _build_match_check(pat, html_slice)
                        if ok:
                            m = pat.regex.search(html_slice) if pat.regex else None
                            snippet = m.group(0) if m else pat.raw
                            record_match(rule, tier, "html", snippet, page_url, pat.raw, ver, conf)

        # Direct Payment Form / Pay Link / Badge / XHR Payment Config matching
        for page in pages:
            if page.get("is_blocked_page"):
                continue
            page_url = str(page.get("url") or root_url)
            tier = int(page.get("tier") or 3)

            # Passive XHR JSON payment config hits (high confidence)
            for hit in page.get("payment_config_hits") or []:
                prov = str(hit.get("provider") or "")
                rule = self.rules.get(prov)
                if not rule:
                    continue
                record_match(
                    rule,
                    tier,
                    "xhr_payment_config",
                    str(hit.get("detail") or prov),
                    str(hit.get("url") or page_url),
                    prov,
                    None,
                    92,
                    direct=True,
                )

            pforms = page.get("payment_forms") or {}
            # 1. Form actions & outbound pay links
            for form in pforms.get("forms") or []:
                action = str(form.get("action") or "")
                if action and action.startswith(("http://", "https://")):
                    for rule in self.rules.values():
                        if rule.display_group != "Payment Providers":
                            continue
                        for pat in (*rule.network, *rule.iframe, *rule.script_src):
                            ok, ver, _ = _build_match_check(pat, action)
                            if ok:
                                matched_domains.add(_extract_base_host(action))
                                record_match(rule, tier, "payment_form_action", action, page_url, pat.raw, ver, 85, direct=True)
                                break
                    for prov, pat_re in _PAYMENT_FORM_PATTERNS:
                        rule = self.rules.get(prov)
                        if rule and pat_re.search(action):
                            record_match(rule, tier, "payment_form_action", f"form action: {action}", page_url, pat_re.pattern, None, 85, direct=True)

                # 2. Payment form fields (ONLY on forms with payment/invoice/donation context)
                fields = form.get("fields") or []
                form_ctx = " ".join([
                    action,
                    str(form.get("id") or ""),
                    str(form.get("class") or ""),
                    " ".join(str(f.get("name") or "") + " " + str(f.get("id") or "") for f in fields),
                ]).lower()
                is_pay_form = bool(_PAY_FORM_CONTEXT_RE.search(form_ctx))
                if not is_pay_form:
                    continue
                for f in fields:
                    fname = str(f.get("name") or "")
                    fid = str(f.get("id") or "")
                    fval = str(f.get("value") or "")
                    flabel = str(f.get("label") or "")
                    hay_candidates: list[tuple[str, str]] = []
                    if fval:
                        hay_candidates.append((fval, f"{fname or fid}={fval}"))
                    if flabel:
                        hay_candidates.append((flabel, f"{fname or fid} ({flabel})"))
                    if fname:
                        hay_candidates.append((fname, f"field {fname}"))
                    for opt in f.get("options") or []:
                        oval = str(opt.get("value") or "")
                        olbl = str(opt.get("label") or "")
                        if oval:
                            hay_candidates.append((oval, f"{fname}={oval}"))
                        if olbl:
                            hay_candidates.append((olbl, f"{fname} ({olbl})"))
                    for hay, desc in hay_candidates:
                        for prov, pat_re in _PAYMENT_FORM_PATTERNS:
                            rule = self.rules.get(prov)
                            if rule and pat_re.search(hay):
                                record_match(
                                    rule,
                                    tier,
                                    "payment_form_option",
                                    f"Payment form option: {desc}",
                                    page_url,
                                    pat_re.pattern,
                                    None,
                                    80,
                                    direct=True,
                                )

            for link in pforms.get("payLinks") or []:
                link_s = str(link or "")
                if not link_s:
                    continue
                link_host = _extract_base_host(link_s)
                if root_host and _is_same_site(link_host, root_host):
                    continue
                for rule in self.rules.values():
                    if rule.display_group != "Payment Providers":
                        continue
                    for pat in (*rule.network, *rule.iframe, *rule.script_src):
                        ok, ver, _ = _build_match_check(pat, link_s)
                        if ok:
                            matched_domains.add(link_host)
                            record_match(rule, tier, "payment_link", link_s, page_url, pat.raw, ver, 85, direct=True)
                            break
                for prov, pat_re in _PAYMENT_FORM_PATTERNS:
                    rule = self.rules.get(prov)
                    if rule and pat_re.search(link_s):
                        record_match(rule, tier, "payment_link", f"Hosted pay link: {link_s}", page_url, pat_re.pattern, None, 85, direct=True)

            # 3. Payment badges (lower confidence, direct=False)
            for badge in pforms.get("badges") or []:
                btext = " ".join([
                    str(badge.get("alt") or ""),
                    str(badge.get("src") or ""),
                    str(badge.get("aria_label") or ""),
                ]).strip()
                if not btext:
                    continue
                for prov, pat_re in _PAYMENT_FORM_PATTERNS:
                    rule = self.rules.get(prov)
                    if rule and pat_re.search(btext):
                        record_match(
                            rule,
                            tier,
                            "payment_badge",
                            f"Payment badge: {btext[:80]}",
                            page_url,
                            pat_re.pattern,
                            None,
                            65,
                            direct=False,
                        )

        # STRICT RUNTIME PROOF POLICY for Payment Providers:
        # Move bundled-only / badge-only payment detections OUT of primary technologies[]
        # into csp_or_bundled_candidates so only live/form/config-verified gateways appear as active!
        live_payment_signals = {
            "network", "iframe", "scriptSrc", "js", "xhr_payment_config",
            "payment_form_action", "payment_link", "payment_form_option",
            "header", "cookie", "url", "html", "probe", "dns:CNAME",
        }
        non_live_candidates: dict[str, dict[str, Any]] = {}
        for nm in list(detected.keys()):
            item = detected[nm]
            if item.get("display_group") != "Payment Providers":
                continue
            evs = item.get("evidence") or []
            sigs = {str(e.get("signal_type") or "") for e in evs}
            if not (sigs & live_payment_signals):
                has_bundle = any("js_bundle" in s for s in sigs)
                reason = (
                    "Bundled in app JS (not triggered live)"
                    if has_bundle
                    else "UI payment badge only (no live SDK observed)"
                )
                sig_type = "js_bundle (supported)" if has_bundle else "payment_badge"
                non_live_candidates[nm] = {
                    "name": item["name"],
                    "display_group": item["display_group"],
                    "categories": item["categories"],
                    "reason": reason,
                    "signal_type": sig_type,
                    "confidence": min(int(item.get("confidence") or 65), 75),
                    "evidence": evs[:5],
                }
                detected.pop(nm, None)

        # Keep CSP-only candidates that were NOT confirmed live in detected
        for nm, cand in csp_candidates.items():
            if nm not in detected and nm not in non_live_candidates:
                non_live_candidates[nm] = cand

        # Weighted Multi-Signal Scoring & Weak Community HTML/CSS filter
        for nm in list(detected.keys()):
            item = detected[nm]
            evs = item.get("evidence") or []
            if not evs:
                continue
            # Cap confidence on individual weak community HTML/CSS patterns
            capped_max = 0
            for e in evs:
                st = str(e.get("signal_type") or "")
                e_conf = int(e.get("confidence") or 0)
                cap = _signal_confidence_cap(st, str(item.get("rule_source") or "community"), e.get("pattern"))
                if e_conf > cap:
                    e["confidence"] = cap
                capped_max = max(capped_max, int(e.get("confidence") or 0))
            distinct_sigs = {str(e.get("signal_type") or "") for e in evs if str(e.get("signal_type") or "") != "implied"}
            if len(distinct_sigs) >= 2:
                capped_max = min(100, capped_max + 5)
            item["confidence"] = capped_max

            # Weak single community HTML/CSS match: isolate Payment/Anti-bot into candidates,
            # cap other groups at 55 so they never look falsely "100% confirmed".
            if (
                item.get("rule_source") == "community"
                and len(evs) == 1
                and str(evs[0].get("signal_type") or "") in {"html", "css"}
                and item["confidence"] <= 55
            ):
                if item.get("display_group") in {"Payment Providers", "Anti-bot & CAPTCHA"}:
                    non_live_candidates[nm] = {
                        "name": item["name"],
                        "display_group": item["display_group"],
                        "categories": item["categories"],
                        "reason": "Weak single HTML/CSS pattern (unverified)",
                        "signal_type": str(evs[0].get("signal_type") or "html"),
                        "confidence": item["confidence"],
                        "evidence": evs[:5],
                    }
                    detected.pop(nm, None)

        # Excludes first: an excluded tech must not imply others.
        def _apply_excludes() -> None:
            excluded_now: set[str] = set()
            for nm in list(detected.keys()):
                r = self.rules.get(nm)
                if r:
                    for ex in r.excludes:
                        if ex in detected and ex != nm:
                            excluded_now.add(ex)
            for ex in excluded_now:
                detected.pop(ex, None)

        _apply_excludes()

        # Resolve implies (1 level + transitive bounded)
        changed = True
        depth_guard = 0
        while changed and depth_guard < 3:
            changed = False
            depth_guard += 1
            for name in list(detected.keys()):
                rule = self.rules.get(name)
                if not rule:
                    continue
                for target_name in rule.implies:
                    target_rule = self.rules.get(target_name)
                    if not target_rule:
                        continue
                    if target_name not in detected:
                        imp_conf = rule.implies_confidence.get(
                            target_name, min(85, detected[name]["confidence"])
                        )
                        detected[target_name] = {
                            "name": target_rule.name,
                            "categories": target_rule.categories,
                            "display_group": target_rule.display_group,
                            "version": None,
                            "confidence": imp_conf,
                            "rule_source": target_rule.source,
                            "implied_by": [name],
                            "evidence": [
                                {
                                    "tier": 5,
                                    "signal_type": "implied",
                                    "pattern": name,
                                    "value_snippet": f"Implied by {name}",
                                    "page_url": root_url,
                                    "direct": False,
                                    "confidence": imp_conf,
                                }
                            ],
                        }
                        changed = True
                    elif name not in detected[target_name]["implied_by"] and name != target_name:
                        detected[target_name]["implied_by"].append(name)

        # Reclassify verification-only DNS TXT detections (e.g. Canva/Notion/HackerOne)
        # into DNS / Hosting / Email so they don't clutter CMS/Frontend/CDN groups.
        for item in detected.values():
            evs = item.get("evidence") or []
            if evs and all(e.get("signal_type") == "dns:TXT (verification)" for e in evs):
                item["display_group"] = "DNS / Hosting / Email"
                item["confidence"] = min(item["confidence"], 70)

        # Apply excludes one more time after implies
        excluded: set[str] = set()
        for name in list(detected.keys()):
            rule = self.rules.get(name)
            if rule:
                for ex in rule.excludes:
                    if ex in detected and ex != name:
                        excluded.add(ex)
        for ex in excluded:
            detected.pop(ex, None)

        # Assign verification_level to every detected technology
        domain_verified_signals = {
            "probe", "dns:TXT (verification)", "dns:TXT", "dns:MX",
            "dns:NS", "dns:CNAME", "certIssuer",
        }
        for item in detected.values():
            evs = item.get("evidence") or []
            sigs = {str(e.get("signal_type") or "") for e in evs}
            if sigs and sigs == {"implied"}:
                item["verification_level"] = "inferred"
            elif sigs and sigs.issubset(domain_verified_signals):
                item["verification_level"] = "domain_verified"
            else:
                item["verification_level"] = "confirmed_live"

        technologies = sorted(
            detected.values(),
            key=lambda t: (DISPLAY_CATEGORIES.index(t["display_group"]) if t["display_group"] in DISPLAY_CATEGORIES else 99, -t["confidence"], t["name"].lower()),
        )

        # Layer 3: Unknown / Unmatched Signals Discovery (grouped by apex domain + auto-classified)
        unmatched = _discover_unmatched_signals(
            root_host=root_host,
            pages=pages,
            csp_domains=csp_domains,
            matched_domains=matched_domains,
            matched_headers=matched_headers,
            matched_cookies=matched_cookies,
        )
        unmatched["csp_or_bundled_candidates"] = sorted(
            non_live_candidates.values(),
            key=lambda c: (
                DISPLAY_CATEGORIES.index(c["display_group"]) if c["display_group"] in DISPLAY_CATEGORIES else 99,
                c["name"].lower(),
            ),
        )
        return technologies, unmatched


def _signal_confidence_cap(signal_type: str, rule_source: str, pattern_raw: str | None) -> int:
    if signal_type in {
        "js", "scriptSrc", "iframe", "network", "xhr_payment_config",
        "header", "certIssuer", "dns:CNAME", "dns:NS", "dns:MX",
    }:
        return 100
    if signal_type in {
        "meta", "cookie", "probe", "payment_form_option", "payment_form_action",
        "payment_link", "favicon_mmh3", "robots.txt", "dom", "url", "js_bundle", "css_var",
    }:
        return 90
    if signal_type in {"html", "css", "script"}:
        if rule_source == "community":
            pat = (pattern_raw or "").split(r"\;")[0]
            if len(pat) < 18 and not any(tok in pat for tok in ("/", ".", "data-", "=")):
                return 55
            return 80
    return 100


def _match_dom_selector(selector: str, elements: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Match a simple CSS selector (including comma-separated lists) against
    collected element records. Rejects combinator selectors whose trailing
    compound is only a bare tag name (e.g. `footer a` -> `a`) to avoid broad
    false positives."""
    raw_sel = selector.strip()
    if not raw_sel or not elements:
        return []
    matched: list[dict[str, Any]] = []
    seen_ids: set[int] = set()
    for branch in raw_sel.split(","):
        b = branch.strip()
        if not b:
            continue
        parts = [p for p in re.split(r"\s*[>+~]\s*|\s+", b) if p]
        if not parts:
            continue
        has_combinator = len(parts) > 1
        sel = parts[-1]
        tag_m = re.match(r"^([a-zA-Z][\w-]*)?", sel)
        tag = (tag_m.group(1) or "").lower() if tag_m else ""
        classes = re.findall(r"\.([\w-]+)", sel)
        ids = re.findall(r"#([\w-]+)", sel)
        attr_reqs = [
            (n, op, v.strip("'\""))
            for n, op, v in re.findall(r"\[\s*([\w:-]+)\s*(?:([*^$~|]?=)\s*\"?([^\]\"]*)\"?)?\s*\]", sel)
        ]
        # Skip combinator selectors whose trailing compound has no #id/.class/[attr].
        if has_combinator and not (classes or ids or attr_reqs):
            continue
        if not (tag or classes or ids or attr_reqs):
            continue
        for el in elements:
            if id(el) in seen_ids:
                continue
            if tag and str(el.get("tag") or "").lower() != tag:
                continue
            if ids and str(el.get("id") or "") not in ids:
                continue
            el_classes = set(str(el.get("class") or "").split()) | set(el.get("classes") or [])
            if any(c not in el_classes for c in classes):
                continue
            attrs: dict[str, str] = {k.lower(): str(v) for k, v in (el.get("attrs") or {}).items()}
            if str(el.get("id")):
                attrs.setdefault("id", str(el.get("id")))
            if el_classes:
                attrs.setdefault("class", " ".join(sorted(el_classes)))
            ok = True
            for aname, op, aval in attr_reqs:
                actual = attrs.get(aname.lower(), "")
                if op == "=" and actual.lower() != aval.lower():
                    ok = False
                elif op == "*=" and aval.lower() not in actual.lower():
                    ok = False
                elif op == "^=" and not actual.lower().startswith(aval.lower()):
                    ok = False
                elif op == "$=" and not actual.lower().endswith(aval.lower()):
                    ok = False
                elif not op and aname.lower() not in attrs:
                    ok = False
            if ok:
                seen_ids.add(id(el))
                matched.append(el)
    return matched


def _extract_base_host(url: str) -> str:
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return ""
    if host.startswith("www."):
        host = host[4:]
    return host


def _is_same_site(host: str, root_host: str) -> bool:
    if not host or not root_host:
        return True
    if host == root_host:
        return True
    if host.endswith("." + root_host) or root_host.endswith("." + host):
        return True
    return False


_PAY_FORM_CONTEXT_RE = re.compile(
    r"(pay|payment|pay-online|payon|checkout|donate|donation|invoice|amount|billing|egift|method|gateway|cardnumber|cvv|vnp_)",
    re.IGNORECASE,
)

# Word-boundary payment provider patterns for form options, actions, links, and badges.
# Strictly specific provider tokens — NO generic words like "card", "bank", or "cash".
_PAYMENT_FORM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Stripe", re.compile(r"\bstripe\b|stripetoken|stripe_pk", re.IGNORECASE)),
    ("PayPal", re.compile(r"\bpaypal\b|paypalobjects", re.IGNORECASE)),
    ("Braintree", re.compile(r"\bbraintree\b|braintree_nonce", re.IGNORECASE)),
    ("Adyen", re.compile(r"\badyen\b", re.IGNORECASE)),
    ("Square", re.compile(r"\bsquareup\b|\bsquare\s*pay\b|\bsquare\s*web\b", re.IGNORECASE)),
    ("CardConnect / CardPointe", re.compile(r"\bcardconnect\b|\bcardpointe\b", re.IGNORECASE)),
    ("Worldpay / Vantiv", re.compile(r"\bworldpay\b|\bvantiv\b", re.IGNORECASE)),
    ("Fiserv / First Data", re.compile(r"\bfiserv\b|\bfirst\s*data\b|\bfirstdata\b|\bpayeezy\b", re.IGNORECASE)),
    ("Clover", re.compile(r"\bclover\b", re.IGNORECASE)),
    ("Authorize.net", re.compile(r"authorize\.net|\bauthorizenet\b|\bx_login\b", re.IGNORECASE)),
    ("CyberSource", re.compile(r"\bcybersource\b", re.IGNORECASE)),
    ("Elavon / Converge", re.compile(r"\belavon\b|\bconvergepay\b|\bconverge\b", re.IGNORECASE)),
    ("Global Payments / Heartland", re.compile(r"global\s*payments|\bglobalpayments\b|\bheartland\b", re.IGNORECASE)),
    ("NMI", re.compile(r"\bnmi\b|networkmerchants|collect\.js", re.IGNORECASE)),
    ("Stax / Fattmerchant", re.compile(r"\bfattmerchant\b|\bstax\s*pay\b|\bstaxpayments\b", re.IGNORECASE)),
    ("BluePay", re.compile(r"\bbluepay\b", re.IGNORECASE)),
    ("Nuvei", re.compile(r"\bnuvei\b|\bsafecharge\b", re.IGNORECASE)),
    ("Paysafe", re.compile(r"\bpaysafe\b", re.IGNORECASE)),
    ("Shift4", re.compile(r"\bshift4\b", re.IGNORECASE)),
    ("FreedomPay", re.compile(r"\bfreedompay\b", re.IGNORECASE)),
    ("Moneris", re.compile(r"\bmoneris\b", re.IGNORECASE)),
    ("QuickBooks Payments", re.compile(r"\bquickbooks\b|\bintuit\s*payments\b", re.IGNORECASE)),
    ("MeevoPay", re.compile(r"\bmeevopay\b", re.IGNORECASE)),
    ("Affirm", re.compile(r"\baffirm\b", re.IGNORECASE)),
    ("Klarna", re.compile(r"\bklarna\b", re.IGNORECASE)),
    ("Afterpay", re.compile(r"\bafterpay\b|\bclearpay\b", re.IGNORECASE)),
    ("Sezzle", re.compile(r"\bsezzle\b", re.IGNORECASE)),
    ("Zip / Quadpay", re.compile(r"\bquadpay\b|\bzip\s*pay\b", re.IGNORECASE)),
    ("Amazon Pay", re.compile(r"amazon\s*pay|\bamazonpay\b", re.IGNORECASE)),
    ("Apple Pay", re.compile(r"apple\s*pay|\bapplepay\b", re.IGNORECASE)),
    ("Google Pay", re.compile(r"google\s*pay|\bgpay\b|\bgooglepay\b", re.IGNORECASE)),
    ("Venmo", re.compile(r"\bvenmo\b", re.IGNORECASE)),
    ("Cash App Pay", re.compile(r"cash\s*app", re.IGNORECASE)),
    ("Paddle", re.compile(r"\bpaddle\b", re.IGNORECASE)),
    ("Lemon Squeezy", re.compile(r"lemon\s*squeezy|\blemonsqueezy\b", re.IGNORECASE)),
    ("Recurly", re.compile(r"\brecurly\b", re.IGNORECASE)),
    ("Chargebee", re.compile(r"\bchargebee\b", re.IGNORECASE)),
    ("Zuora", re.compile(r"\bzuora\b", re.IGNORECASE)),
    ("FastSpring", re.compile(r"\bfastspring\b", re.IGNORECASE)),
    ("2Checkout / Verifone", re.compile(r"\b2checkout\b|\bverifone\b", re.IGNORECASE)),
    ("Mollie", re.compile(r"\bmollie\b", re.IGNORECASE)),
    ("PayU", re.compile(r"\bpayu\b", re.IGNORECASE)),
    ("MercadoPago", re.compile(r"mercado\s*pago|\bmercadopago\b", re.IGNORECASE)),
    ("GoCardless", re.compile(r"\bgocardless\b", re.IGNORECASE)),
    ("Flywire", re.compile(r"\bflywire\b", re.IGNORECASE)),
    ("CharityEngine", re.compile(r"\bcharityengine\b", re.IGNORECASE)),
    ("Blackbaud", re.compile(r"\bblackbaud\b", re.IGNORECASE)),
    ("Donorbox", re.compile(r"\bdonorbox\b", re.IGNORECASE)),
    ("Givebutter", re.compile(r"\bgivebutter\b", re.IGNORECASE)),
    ("Razorpay", re.compile(r"\brazorpay\b", re.IGNORECASE)),
    ("VNPay", re.compile(r"\bvnpay\b|\bvnp_txnref\b|\bvnp_tmncode\b", re.IGNORECASE)),
    ("MoMo", re.compile(r"\bmomo\b|ví\s*momo", re.IGNORECASE)),
    ("ZaloPay", re.compile(r"\bzalopay\b", re.IGNORECASE)),
    ("OnePay", re.compile(r"\bonepay\b", re.IGNORECASE)),
    ("PayOS", re.compile(r"\bpayos\b", re.IGNORECASE)),
    ("SePay", re.compile(r"\bsepay\b", re.IGNORECASE)),
    ("AlePay", re.compile(r"\balepay\b", re.IGNORECASE)),
    ("BaoKim", re.compile(r"\bbaokim\b|bảo\s*kim", re.IGNORECASE)),
    ("NganLuong", re.compile(r"\bnganluong\b|ngân\s*lượng", re.IGNORECASE)),
    ("9Pay", re.compile(r"\b9pay\b", re.IGNORECASE)),
    ("Fundiin", re.compile(r"\bfundiin\b", re.IGNORECASE)),
    ("ShopeePay", re.compile(r"\bshopeepay\b", re.IGNORECASE)),
    ("Kredivo", re.compile(r"\bkredivo\b", re.IGNORECASE)),
    ("Xendit", re.compile(r"\bxendit\b", re.IGNORECASE)),
    ("Midtrans", re.compile(r"\bmidtrans\b", re.IGNORECASE)),
    ("Omise / Opn", re.compile(r"\bomise\b", re.IGNORECASE)),
    ("2C2P", re.compile(r"\b2c2p\b", re.IGNORECASE)),
    ("Payoo", re.compile(r"\bpayoo\b", re.IGNORECASE)),
    ("VTC Pay", re.compile(r"\bvtcpay\b|vtc\s*pay", re.IGNORECASE)),
    ("AppotaPay", re.compile(r"\bappotapay\b", re.IGNORECASE)),
    ("NextPay / mPOS", re.compile(r"\bnextpay\b|\bmpos\.vn\b", re.IGNORECASE)),
)


def _classify_unknown_domain(domain: str, sample_urls: list[str], resource_types: set[str]) -> str:
    hay = (domain + " " + " ".join(sample_urls)).lower()
    if (
        any(k in hay for k in ("captcha", "challenge", "turnstile", "datadome", "perimeterx", "arkose", "geetest", "fingerprint", "kpsdk"))
        or re.search(r"\b(?:bot|antibot|botmanager)\b", hay)
    ):
        return "Likely Anti-bot / CAPTCHA"
    if any(k in hay for k in (
        "pay", "checkout", "billing", "stripe", "adyen", "klarna", "momo", "vnpay", "zalopay",
        "onepay", "cardconnect", "cardpointe", "worldpay", "vantiv", "fiserv", "firstdata",
        "cybersource", "authorize", "braintree", "square", "clover", "elavon", "converge",
        "nmi", "nuvei", "paysafe", "affirm", "afterpay", "sezzle", "mollie", "xendit",
        "midtrans", "omise", "2c2p", "razorpay", "paypal", "charityengine", "blackbaud",
        "donorbox", "givebutter", "recurly", "chargebee", "paddle", "fastspring",
        "meevopay", "gocardless", "flywire", "wallet",
    )):
        return "Likely Payment"
    if any(k in hay for k in ("auth", "login", "oauth", "oidc", "sso", "identity", "cognito", "clerk", "okta", "keycloak")):
        return "Likely Auth / Identity"
    if any(k in hay for k in ("chat", "support", "intercom", "crisp", "zendesk", "freshchat", "helpdesk", "widget", "messenger", "tawk")):
        return "Likely Chat / Support"
    if any(k in hay for k in ("analytic", "telemetry", "metrics", "pixel", "track", "collect", "beacon", "gtag", "stats", "rum", "sentry", "datadog", "posthog", "mixpanel", "clarity", "hotjar", "ads", "doubleclick")):
        return "Likely Analytics / Ads"
    if any(k in hay for k in ("cdn", "static", "assets", "media", "img", "image", "cloudfront", "akamai", "fastly", "edge", "fonts")):
        return "Likely CDN / Assets"
    if "iframe" in resource_types:
        return "Embedded Frame / Widget"
    return "Unknown"


def _discover_unmatched_signals(
    root_host: str,
    pages: list[dict[str, Any]],
    csp_domains: list[dict[str, str]],
    matched_domains: set[str],
    matched_headers: set[str],
    matched_cookies: set[str],
) -> dict[str, Any]:
    from app.scanner.tier1_network import extract_apex_domain

    domain_stats: dict[str, dict[str, Any]] = {}
    csp_only_stats: dict[str, dict[str, Any]] = {}
    interesting_headers: dict[str, dict[str, str]] = {}
    interesting_cookies: dict[str, dict[str, Any]] = {}

    def _add_to_store(store: dict[str, dict[str, Any]], url: str, resource_type: str, page_url: str) -> None:
        host = _extract_base_host(url)
        if not host or _is_same_site(host, root_host):
            return
        if host in matched_domains:
            return
        if any(md and (host.endswith("." + md) or md.endswith("." + host)) for md in matched_domains):
            return
        apex = extract_apex_domain(host)
        entry = store.setdefault(
            apex,
            {
                "domain": apex,
                "subdomains": set(),
                "resource_types": set(),
                "request_count": 0,
                "sample_urls": [],
                "pages_seen": set(),
            },
        )
        entry["subdomains"].add(host)
        entry["request_count"] += 1
        entry["resource_types"].add(resource_type or "other")
        if page_url:
            entry["pages_seen"].add(page_url)
        clean_url = sanitize_text(url, 220)
        if clean_url and clean_url not in entry["sample_urls"] and len(entry["sample_urls"]) < 4:
            entry["sample_urls"].append(clean_url)

    for page in pages:
        page_url = str(page.get("url") or "")
        for req in page.get("network_requests") or []:
            _add_to_store(domain_stats, str(req.get("url") or ""), str(req.get("resource_type") or "other"), page_url)
        for src in page.get("script_srcs") or []:
            _add_to_store(domain_stats, src, "script", page_url)
        for if_url in page.get("iframes") or []:
            _add_to_store(domain_stats, if_url, "iframe", page_url)
        for css_url in page.get("stylesheets") or []:
            _add_to_store(domain_stats, css_url, "stylesheet", page_url)

        for k, v in (page.get("headers") or {}).items():
            kl = k.lower()
            if kl in matched_headers or kl in _GENERIC_HEADERS:
                continue
            if kl.startswith(("x-", "cf-", "fly-", "rndr-", "akamai", "fastly", "sucuri", "incap", "dd-", "px-", "opc-")) or kl in {"server", "via", "powered-by"}:
                interesting_headers.setdefault(
                    kl,
                    {"name": kl, "value": sanitize_text(str(v), 200), "page_url": page_url},
                )

        for cookie in page.get("cookies") or []:
            cname = str(cookie.get("name") or "")
            cl = cname.lower()
            if cname and cl not in matched_cookies:
                interesting_cookies.setdefault(
                    cl,
                    {
                        "name": cname,
                        "secure": bool(cookie.get("secure")),
                        "http_only": bool(cookie.get("http_only")),
                        "page_url": page_url,
                    },
                )

    for csp in csp_domains or []:
        dom = str(csp.get("domain") or "")
        if not dom:
            continue
        apex = extract_apex_domain(_extract_base_host(f"https://{dom}/"))
        if apex in domain_stats:
            continue
        _add_to_store(csp_only_stats, f"https://{dom}/", f"csp:{csp.get('directive', 'src')}", "")

    def _serialize_domains(store: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {
                "domain": d["domain"],
                "subdomains": sorted(d["subdomains"])[:10],
                "resource_types": sorted(d["resource_types"]),
                "request_count": d["request_count"],
                "sample_urls": d["sample_urls"],
                "pages_seen": sorted(d["pages_seen"])[:5],
                "probable_category": _classify_unknown_domain(
                    d["domain"], d["sample_urls"], d["resource_types"]
                ),
            }
            for d in sorted(store.values(), key=lambda x: (-x["request_count"], x["domain"]))[:80]
        ]

    return {
        "unmatched_third_party_domains": _serialize_domains(domain_stats),
        "csp_only_domains": _serialize_domains(csp_only_stats),
        "interesting_headers": list(interesting_headers.values())[:50],
        "interesting_cookies": list(interesting_cookies.values())[:50],
    }
