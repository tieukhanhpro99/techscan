export type ScanDepth = 'fast' | 'standard' | 'deep'
export type StealthMode = 'off' | 'auto' | 'on'
export type ScanStatus = 'queued' | 'running' | 'completed' | 'partial' | 'challenged' | 'blocked' | 'failed'
export type CartProbeStatus = 'not_run' | 'product_found' | 'added_to_cart' | 'checkout_reached' | 'login_required' | 'failed'

export interface ScanRequestPayload {
  url: string
  depth: ScanDepth
  max_pages: number
  use_stealth: StealthMode
  proxy_url?: string
  safe_cart_probe: boolean
  save_screenshots: boolean
  include_raw: boolean
}

export interface ScanAccepted {
  id: string
  job_id: string
  status: ScanStatus
  domain: string
  url: string
  events_url: string
  result_url: string
}

export interface EvidenceItem {
  tier: number
  signal_type: string
  pattern?: string | null
  value_snippet: string
  page_url: string
  direct: boolean
  confidence: number
  seen_on_pages?: number
}

export interface TechMatch {
  name: string
  categories: string[]
  display_group: string
  version: string | null
  confidence: number
  rule_source: 'community' | 'custom' | 'merged'
  verification_level?: 'confirmed_live' | 'domain_verified' | 'inferred'
  implied_by: string[]
  evidence: EvidenceItem[]
}

export interface UnmatchedDomain {
  domain: string
  subdomains?: string[]
  resource_types: string[]
  request_count: number
  sample_urls: string[]
  pages_seen: string[]
  probable_category?: string
}

export interface CandidateTech {
  name: string
  display_group: string
  categories: string[]
  reason: string
  signal_type: string
  confidence: number
  evidence?: EvidenceItem[]
}

export interface UnmatchedSignals {
  unmatched_third_party_domains: UnmatchedDomain[]
  interesting_headers: { name: string; value: string; page_url: string }[]
  interesting_cookies: { name: string; secure: boolean; http_only: boolean; page_url: string }[]
  csp_or_bundled_candidates?: CandidateTech[]
  csp_only_domains?: UnmatchedDomain[]
}

export interface CartProbeStep {
  step: string
  status: 'info' | 'ok' | 'skipped' | 'blocked' | 'warning' | 'error'
  detail: string
  url?: string | null
  timestamp: string
}

export interface CartProbeResult {
  status: CartProbeStatus
  reason: string
  product_url?: string | null
  cart_url?: string | null
  checkout_url?: string | null
  hard_stop_triggered: boolean
  signals_captured?: Record<string, number>
  steps: CartProbeStep[]
  screenshots: { filename: string; label: string; url: string }[]
}

export interface CrawledPageSummary {
  url: string
  final_url?: string | null
  label: string
  status_code?: number | null
  title?: string | null
  error?: string | null
  scripts_count: number
  iframes_count: number
  network_requests_count: number
  challenge_detected: string[]
  duration_ms: number
}

export interface SecurityHeadersReport {
  headers: Record<string, { present: boolean; value: string | null; weight: number; effective_weight?: number; note?: string | null }>
  present_count: number
  total_checked: number
  score: number
  grade: string
}

export interface TlsInfo {
  host?: string | null
  port?: number | null
  tls_version?: string | null
  cipher?: string | null
  issuer?: string | null
  issuer_cn?: string | null
  issuer_org?: string | null
  subject?: string | null
  san?: string[]
  not_before?: string | null
  not_after?: string | null
  days_until_expiry?: number | null
  within_validity_period?: boolean | null
  verified?: boolean | null
  error?: string | null
}

export interface DnsReport {
  host: string
  apex_domain?: string | null
  records: Record<string, string[]>
  spf_services: string[]
  dmarc: string[]
  dkim?: { selector: string; records: string[] }[]
  verification_tokens: { service: string; token_preview: string }[]
  inferred_providers: { provider: string; category: string; source: string }[]
  asn_matches: { ip: string; provider: string; cidr: string; category: string; asn?: string | null }[]
  error?: string | null
}

export interface ScanReport {
  id: string
  job_id: string
  url: string
  domain: string
  depth: ScanDepth
  scan_status: ScanStatus
  created_at: string
  completed_at?: string | null
  duration_ms: number
  summary: {
    domain: string
    url: string
    final_url?: string | null
    http_status?: number | null
    http_version?: string | null
    title?: string | null
    duration_ms: number
    technology_count: number
    security_score: number
    security_grade: string
    challenge_detected: string[]
    bypass_requested: StealthMode
    bypass_attempted: boolean
    bypass_succeeded: boolean | null
    bypass_note?: string | null
    cart_probe_status: CartProbeStatus
    pages_crawled: number
    unmatched_domains_count: number
  }
  technologies: TechMatch[]
  technologies_by_group: Record<string, TechMatch[]>
  unmatched_signals: UnmatchedSignals
  dns?: DnsReport | null
  tls?: TlsInfo | null
  security_headers: SecurityHeadersReport
  redirect_chain: { url: string; status_code: number; location?: string | null }[]
  response_headers: Record<string, string>
  cookies: { name: string; secure: boolean; http_only: boolean; same_site?: string | null; path?: string; domain?: string }[]
  robots_txt?: { found: boolean; length?: number; disallows?: string[]; sitemaps?: string[]; preview?: string } | null
  sitemap_xml?: { found: boolean; url_count?: number; urls?: string[] } | null
  security_txt?: { found: boolean; preview?: string } | null
  favicon?: { found: boolean; url?: string; content_type?: string; size_bytes?: number; mmh3_hash?: number } | null
  probes: { path: string; url: string; status_code?: number | null; content_type?: string | null; found: boolean; snippet?: string | null; error?: string | null }[]
  crawled_pages: CrawledPageSummary[]
  cart_probe_result: CartProbeResult
  network_requests: { url: string; method: string; resource_type: string; status?: number | null; mime_type?: string | null; domain?: string; failed?: boolean }[]
  screenshots: { filename: string; label: string; url: string }[]
  challenge_detected: string[]
  bypass_attempted: boolean
  bypass_succeeded: boolean | null
  bypass_note?: string | null
  tier_errors: Record<string, string>
  warnings: string[]
  platform_insights?: Record<string, unknown>
  csp_domains?: { directive: string; domain: string; url: string }[]
  raw?: Record<string, unknown> | null
}

export interface ScanHistoryItem {
  id: string
  url: string
  domain: string
  depth: ScanDepth
  status: ScanStatus
  scan_status?: ScanStatus
  technology_count: number
  challenge_detected: string[]
  cart_probe_status: CartProbeStatus
  duration_ms: number
  created_at: string
  completed_at?: string | null
}

export interface ScanHistoryResponse {
  items: ScanHistoryItem[]
  total: number
  page: number
  size: number
  has_more: boolean
}

export interface CompareResponse {
  scan_a: { id: string; domain: string; url: string; created_at: string; scan_status: string; technology_count: number; security_score: number }
  scan_b: { id: string; domain: string; url: string; created_at: string; scan_status: string; technology_count: number; security_score: number }
  added: { name: string; version?: string | null; display_group?: string; confidence?: number }[]
  removed: { name: string; version?: string | null; display_group?: string; confidence?: number }[]
  version_changed: { name: string; display_group?: string; from_version?: string | null; to_version?: string | null }[]
  unchanged_count: number
  security_score_diff: number
  challenge_diff: { added: string[]; removed: string[] }
}

export interface SSEEvent {
  event: string
  message: string
  progress: number | null
  tier: number | null
  timestamp: string
  data?: Record<string, unknown>
}

export interface HealthResponse {
  status: string
  sqlite: string
  auth_enabled: boolean
  architecture: string
  python_version: string
  playwright: { installed: boolean; chromium_available: boolean; executable_path?: string | null; detail?: string }
  camoufox: { installed: boolean; available?: boolean; binary_available?: boolean; bypass_enabled: boolean; architecture?: string; arm64?: boolean; detail?: string }
  rules: { community_count: number; custom_count: number; merged_count: number; total_count: number }
  concurrency: { max_browsers: number; max_fast_scans: number }
  retention_days: number
}

export interface RuleCatalogResponse {
  community_count: number
  custom_count: number
  merged_count: number
  total_count: number
  categories: Record<string, number>
  rules: { name: string; categories: string[]; display_group: string; source: string; signals_count: number }[]
  last_synced_at?: string | null
}
