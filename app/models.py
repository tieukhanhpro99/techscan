from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

ScanDepth = Literal["fast", "standard", "deep"]
StealthMode = Literal["off", "auto", "on"]
ScanStatus = Literal["queued", "running", "completed", "partial", "challenged", "blocked", "failed"]
CartProbeStatus = Literal[
    "not_run",
    "product_found",
    "added_to_cart",
    "checkout_reached",
    "login_required",
    "failed",
]

DISPLAY_CATEGORIES = [
    "CMS & E-commerce",
    "Frontend",
    "Backend & Server",
    "CDN / WAF",
    "Anti-bot & CAPTCHA",
    "Payment Providers",
    "Analytics & Chat",
    "DNS / Hosting / Email",
    "Other",
]


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    url: str = Field(..., min_length=1, max_length=2048)
    depth: ScanDepth = "standard"
    max_pages: int = Field(default=8, ge=1, le=25)
    use_stealth: StealthMode = "off"
    proxy_url: str | None = Field(default=None, max_length=512)
    safe_cart_probe: bool = False
    save_screenshots: bool = False
    include_raw: bool = False

    @field_validator("url")
    @classmethod
    def normalize_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL must not be empty")
        if re.search(r"\s", cleaned):
            raise ValueError("URL must not contain spaces — please enter a single URL.")
        if "://" not in cleaned:
            cleaned = f"https://{cleaned}"
        return cleaned

    @field_validator("proxy_url")
    @classmethod
    def clean_proxy(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        # Validate early so a bad proxy returns HTTP 422 instead of a failed report.
        from app.security import validate_proxy_url

        return validate_proxy_url(cleaned)


class EvidenceItem(BaseModel):
    tier: int
    signal_type: str
    pattern: str | None = None
    value_snippet: str
    page_url: str
    direct: bool = True
    confidence: int = 100
    seen_on_pages: int = 1


class TechMatch(BaseModel):
    name: str
    categories: list[str]
    display_group: str = "Other"
    version: str | None = None
    confidence: int = Field(ge=0, le=100)
    rule_source: Literal["community", "custom", "merged"]
    verification_level: Literal["confirmed_live", "domain_verified", "inferred"] = "confirmed_live"
    implied_by: list[str] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)


class UnmatchedDomain(BaseModel):
    domain: str
    subdomains: list[str] = Field(default_factory=list)
    resource_types: list[str] = Field(default_factory=list)
    request_count: int = 0
    sample_urls: list[str] = Field(default_factory=list)
    pages_seen: list[str] = Field(default_factory=list)
    probable_category: str = "Unknown"


class CustomRuleCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    category: str = Field(..., min_length=1, max_length=80)
    domain_pattern: str = Field(..., min_length=1, max_length=200)
    signal_types: list[Literal["network", "scriptSrc", "iframe"]] = Field(
        default_factory=lambda: ["network", "scriptSrc", "iframe"]
    )


class UnmatchedSignals(BaseModel):
    unmatched_third_party_domains: list[UnmatchedDomain] = Field(default_factory=list)
    interesting_headers: list[dict[str, str]] = Field(default_factory=list)
    interesting_cookies: list[dict[str, Any]] = Field(default_factory=list)
    csp_or_bundled_candidates: list[dict[str, Any]] = Field(default_factory=list)
    csp_only_domains: list[dict[str, Any]] = Field(default_factory=list)


class CartProbeStep(BaseModel):
    step: str
    status: Literal["info", "ok", "skipped", "blocked", "warning", "error"]
    detail: str
    url: str | None = None
    timestamp: str


class CartProbeResult(BaseModel):
    status: CartProbeStatus = "not_run"
    reason: str = ""
    product_url: str | None = None
    cart_url: str | None = None
    checkout_url: str | None = None
    hard_stop_triggered: bool = False
    signals_captured: dict[str, int] = Field(default_factory=dict)
    steps: list[CartProbeStep] = Field(default_factory=list)
    screenshots: list[dict[str, str]] = Field(default_factory=list)


class CrawledPageSummary(BaseModel):
    url: str
    final_url: str | None = None
    label: str = "page"
    status_code: int | None = None
    title: str | None = None
    error: str | None = None
    scripts_count: int = 0
    iframes_count: int = 0
    network_requests_count: int = 0
    challenge_detected: list[str] = Field(default_factory=list)
    duration_ms: int = 0


class SecurityHeadersReport(BaseModel):
    headers: dict[str, dict[str, Any]] = Field(default_factory=dict)
    present_count: int = 0
    total_checked: int = 6
    score: int = 0
    grade: str = "F"


class TlsInfo(BaseModel):
    host: str | None = None
    port: int | None = None
    tls_version: str | None = None
    cipher: str | None = None
    issuer: str | None = None
    issuer_cn: str | None = None
    issuer_org: str | None = None
    subject: str | None = None
    san: list[str] = Field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    days_until_expiry: int | None = None
    within_validity_period: bool | None = None
    verified: bool | None = None
    error: str | None = None


class AsnMatch(BaseModel):
    ip: str
    provider: str
    cidr: str
    category: str = "Cloud / CDN"
    asn: str | None = None


class DnsReport(BaseModel):
    host: str
    apex_domain: str | None = None
    records: dict[str, list[str]] = Field(default_factory=dict)
    spf_services: list[str] = Field(default_factory=list)
    dmarc: list[str] = Field(default_factory=list)
    dkim: list[dict[str, Any]] = Field(default_factory=list)
    verification_tokens: list[dict[str, str]] = Field(default_factory=list)
    inferred_providers: list[dict[str, str]] = Field(default_factory=list)
    asn_matches: list[AsnMatch] = Field(default_factory=list)
    error: str | None = None


class RedirectHop(BaseModel):
    url: str
    status_code: int
    location: str | None = None


class ProbeResult(BaseModel):
    path: str
    url: str
    status_code: int | None = None
    content_type: str | None = None
    found: bool = False
    snippet: str | None = None
    error: str | None = None


class ScanSummary(BaseModel):
    domain: str
    url: str
    final_url: str | None = None
    http_status: int | None = None
    http_version: str | None = None
    title: str | None = None
    duration_ms: int = 0
    technology_count: int = 0
    security_score: int = 0
    security_grade: str = "F"
    challenge_detected: list[str] = Field(default_factory=list)
    bypass_requested: StealthMode = "off"
    bypass_attempted: bool = False
    bypass_succeeded: bool | None = None
    bypass_note: str | None = None
    cart_probe_status: CartProbeStatus = "not_run"
    pages_crawled: int = 0
    unmatched_domains_count: int = 0


class ScanAcceptedResponse(BaseModel):
    id: str
    job_id: str
    status: ScanStatus
    domain: str
    url: str
    events_url: str
    result_url: str


class ScanReport(BaseModel):
    id: str
    job_id: str
    url: str
    domain: str
    depth: ScanDepth
    scan_status: ScanStatus
    created_at: str
    completed_at: str | None = None
    duration_ms: int = 0
    summary: ScanSummary
    technologies: list[TechMatch] = Field(default_factory=list)
    technologies_by_group: dict[str, list[TechMatch]] = Field(default_factory=dict)
    unmatched_signals: UnmatchedSignals = Field(default_factory=UnmatchedSignals)
    dns: DnsReport | None = None
    tls: TlsInfo | None = None
    security_headers: SecurityHeadersReport = Field(default_factory=SecurityHeadersReport)
    redirect_chain: list[RedirectHop] = Field(default_factory=list)
    response_headers: dict[str, str] = Field(default_factory=dict)
    cookies: list[dict[str, Any]] = Field(default_factory=list)
    robots_txt: dict[str, Any] | None = None
    sitemap_xml: dict[str, Any] | None = None
    security_txt: dict[str, Any] | None = None
    favicon: dict[str, Any] | None = None
    probes: list[ProbeResult] = Field(default_factory=list)
    crawled_pages: list[CrawledPageSummary] = Field(default_factory=list)
    cart_probe_result: CartProbeResult = Field(default_factory=CartProbeResult)
    network_requests: list[dict[str, Any]] = Field(default_factory=list)
    screenshots: list[dict[str, str]] = Field(default_factory=list)
    challenge_detected: list[str] = Field(default_factory=list)
    bypass_attempted: bool = False
    bypass_succeeded: bool | None = None
    bypass_note: str | None = None
    tier_errors: dict[str, str] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    platform_insights: dict[str, Any] = Field(default_factory=dict)
    csp_domains: list[dict[str, str]] = Field(default_factory=list)
    raw: dict[str, Any] | None = None


class CompareResponse(BaseModel):
    scan_a: dict[str, Any]
    scan_b: dict[str, Any]
    added: list[dict[str, Any]]
    removed: list[dict[str, Any]]
    version_changed: list[dict[str, Any]]
    unchanged_count: int
    security_score_diff: int
    challenge_diff: dict[str, list[str]]


class RuleCatalogResponse(BaseModel):
    community_count: int
    custom_count: int
    merged_count: int
    total_count: int
    categories: dict[str, int]
    rules: list[dict[str, Any]]
    last_synced_at: str | None = None


class HealthResponse(BaseModel):
    status: str
    sqlite: str
    auth_enabled: bool
    architecture: str
    python_version: str
    playwright: dict[str, Any]
    camoufox: dict[str, Any]
    rules: dict[str, int]
    concurrency: dict[str, int]
    retention_days: int
