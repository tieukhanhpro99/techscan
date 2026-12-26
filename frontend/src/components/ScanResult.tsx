import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  Download,
  ExternalLink,
  HelpCircle,
  Layers,
  Network,
  Shield,
  ShoppingCart,
  XCircle,
} from 'lucide-react'
import { api, getStoredApiKey } from '../api/client'
import type { ScanReport, TechMatch } from '../types'
import { formatDateTime, formatDuration, safeExternalUrl } from '../utils/sanitize'

type ResultTab = 'tech' | 'unknown' | 'crawl' | 'network' | 'raw'

interface ScanResultProps {
  report: ScanReport
  onBack: () => void
}

const STATUS_BADGE: Record<string, string> = {
  completed: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  partial: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  challenged: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
  blocked: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  failed: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
}

function TechCard({ tech }: { tech: TechMatch }) {
  const [open, setOpen] = useState(false)
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/70 transition hover:border-slate-700">
      <button
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center justify-between gap-2 p-3 text-left"
      >
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-slate-100">{tech.name}</span>
            {tech.version && (
              <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                v{tech.version}
              </span>
            )}
            <span
              className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                tech.rule_source === 'custom'
                  ? 'bg-indigo-500/15 text-indigo-300'
                  : tech.rule_source === 'merged'
                  ? 'bg-purple-500/15 text-purple-300'
                  : 'bg-slate-800 text-slate-400'
              }`}
            >
              {tech.rule_source}
            </span>
            {(tech.display_group === 'Payment Providers' || tech.display_group === 'Anti-bot & CAPTCHA') &&
              tech.verification_level && (
                <span
                  className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${
                    tech.verification_level === 'confirmed_live'
                      ? 'border-emerald-500/30 bg-emerald-500/15 text-emerald-300'
                      : tech.verification_level === 'domain_verified'
                      ? 'border-cyan-500/30 bg-cyan-500/15 text-cyan-300'
                      : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                  }`}
                >
                  {tech.verification_level === 'confirmed_live'
                    ? 'Live'
                    : tech.verification_level === 'domain_verified'
                    ? 'Domain Verified'
                    : 'Inferred'}
                </span>
              )}
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
            <span>Confidence {tech.confidence}%</span>
            {tech.categories?.length > 0 && (
              <>
                <span>•</span>
                <span>{tech.categories.join(', ')}</span>
              </>
            )}
            <span>•</span>
            <span>{tech.evidence.length} evidence</span>
            {tech.implied_by.length > 0 && (
              <>
                <span>•</span>
                <span className="text-slate-500">via {tech.implied_by.join(', ')}</span>
              </>
            )}
          </div>
        </div>
        {open ? (
          <ChevronDown className="h-4 w-4 shrink-0 text-slate-400" />
        ) : (
          <ChevronRight className="h-4 w-4 shrink-0 text-slate-400" />
        )}
      </button>

      {open && (
        <div className="space-y-1.5 border-t border-slate-800/80 bg-slate-900/50 p-3">
          {tech.evidence.map((ev, i) => {
            const safeUrl = safeExternalUrl(ev.page_url)
            return (
              <div key={i} className="rounded-lg border border-slate-800 bg-slate-950 p-2 text-[11px]">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                    T{ev.tier}
                  </span>
                  <span className="font-mono text-slate-300">{ev.signal_type}</span>
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] ${
                      ev.direct ? 'bg-emerald-500/10 text-emerald-300' : 'bg-amber-500/10 text-amber-300'
                    }`}
                  >
                    {ev.direct ? 'direct' : 'inferred'}
                  </span>
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                    {ev.confidence}%
                  </span>
                  {ev.seen_on_pages && ev.seen_on_pages > 1 && (
                    <span className="rounded bg-indigo-500/15 px-1.5 py-0.5 font-mono text-[10px] text-indigo-300">
                      ×{ev.seen_on_pages} pages
                    </span>
                  )}
                </div>
                <div className="mt-1 break-all font-mono text-slate-400">{ev.value_snippet}</div>
                {ev.pattern && (
                  <div className="mt-0.5 break-all font-mono text-[10px] text-slate-500">
                    pattern: {ev.pattern}
                  </div>
                )}
                {safeUrl && (
                  <a
                    href={safeUrl}
                    target="_blank"
                    rel="noreferrer noopener"
                    className="mt-1 inline-flex items-center gap-1 break-all text-cyan-400 hover:underline"
                  >
                    <span>{safeUrl}</span>
                    <ExternalLink className="h-2.5 w-2.5 shrink-0" />
                  </a>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

export function ScanResult({ report, onBack }: ScanResultProps) {
  const [tab, setTab] = useState<ResultTab>('tech')
  const [netFilter, setNetFilter] = useState('')
  const [copied, setCopied] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [exportError, setExportError] = useState<string | null>(null)
  const [lightbox, setLightbox] = useState<{ url: string; label: string } | null>(null)
  const [promoteDomain, setPromoteDomain] = useState<string | null>(null)
  const [ruleName, setRuleName] = useState('')
  const [ruleCategory, setRuleCategory] = useState('Analytics & Chat')
  const [ruleSaving, setRuleSaving] = useState(false)
  const [ruleMsg, setRuleMsg] = useState<string | null>(null)
  const [showCandidates, setShowCandidates] = useState(false)
  const [showCspDomains, setShowCspDomains] = useState(false)

  // Always call hooks unconditionally before any early return.
  const filteredNetwork = useMemo(() => {
    const reqs = report.network_requests || []
    const q = netFilter.trim().toLowerCase()
    if (!q) return reqs
    return reqs.filter(
      (r) =>
        r.url.toLowerCase().includes(q) ||
        (r.resource_type || '').toLowerCase().includes(q) ||
        (r.domain || '').toLowerCase().includes(q)
    )
  }, [netFilter, report.network_requests])

  // In-progress skeleton (queued/running) or legacy rows: never dereference blindly.
  if (!report.summary || !report.technologies_by_group || !report.unmatched_signals) {
    return (
      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-8 text-center">
        <button
          onClick={onBack}
          className="mb-4 flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
        >
          <ArrowLeft className="h-3.5 w-3.5" /> Back to History
        </button>
        <p className="text-sm text-slate-300">
          Scan is <span className="font-semibold text-cyan-300">{report.scan_status}</span> — results
          are not available yet.
        </p>
        <p className="mt-1 font-mono text-xs text-slate-500">{report.url}</p>
      </div>
    )
  }

  const s = report.summary
  const finalSafeUrl = safeExternalUrl(s.final_url || report.url)
  const bypassLabel =
    s.bypass_attempted || report.bypass_attempted
      ? `attempted${(s.bypass_succeeded ?? report.bypass_succeeded) === true ? ' — succeeded' : (s.bypass_succeeded ?? report.bypass_succeeded) === false ? ' — still challenged' : ''}`
      : `not attempted (mode: ${s.bypass_requested})`

  const curlPayload = JSON.stringify({
    url: report.url,
    depth: report.depth,
    max_pages: 8,
    use_stealth: s.bypass_requested,
    safe_cart_probe: report.cart_probe_result.status !== 'not_run',
    save_screenshots: report.screenshots.length > 0,
    include_raw: Boolean(report.raw),
  })
  const curlSnippet =
    `curl -sS -X POST "${window.location.origin}/api/v1/scans?wait=true" \\\n` +
    `  -H "Content-Type: application/json" \\\n` +
    (getStoredApiKey() ? `  -H "X-API-Key: <YOUR_API_KEY>" \\\n` : '') +
    `  -d '${curlPayload.replace(/'/g, `'\\''`)}'`

  const copyText = (text: string) => {
    const done = () => {
      setCopied(true)
      setTimeout(() => setCopied(false), 1800)
    }
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done))
    } else {
      fallbackCopy(text, done)
    }
  }
  const fallbackCopy = (text: string, done: () => void) => {
    try {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      document.execCommand('copy')
      document.body.removeChild(ta)
      done()
    } catch {
      /* clipboard unavailable in this context */
    }
  }

  const tabs: { id: ResultTab; label: string; icon: typeof Layers; badge?: number }[] = [
    { id: 'tech', label: 'Technologies', icon: Layers, badge: s.technology_count },
    {
      id: 'unknown',
      label: 'Unknown / Unmatched SDKs',
      icon: HelpCircle,
      badge: report.unmatched_signals.unmatched_third_party_domains.length,
    },
    {
      id: 'crawl',
      label: 'Crawled Pages & Cart Probe',
      icon: ShoppingCart,
      badge: report.crawled_pages.length,
    },
    { id: 'network', label: 'Network, DNS, TLS & Headers', icon: Network },
    { id: 'raw', label: 'Raw JSON & cURL', icon: Code2 },
  ]

  return (
    <div className="space-y-5">
      {/* Top Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          onClick={onBack}
          className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800 hover:text-white"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>Back</span>
        </button>

        <div className="flex items-center gap-2">
          {exportError && <span className="text-xs text-rose-300">{exportError}</span>}
          <button
            type="button"
            disabled={exporting}
            onClick={async () => {
              setExporting(true)
              setExportError(null)
              try {
                await api.downloadExport(report.id)
              } catch (err) {
                setExportError(err instanceof Error ? err.message : 'Export failed')
              } finally {
                setExporting(false)
              }
            }}
            className="flex items-center gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5" />
            <span>{exporting ? 'Exporting…' : 'Export JSON'}</span>
          </button>
        </div>
      </div>

      {/* Overview Banner */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 shadow-xl">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-xl font-bold text-white">{report.domain}</h2>
              <span
                className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase ${
                  STATUS_BADGE[report.scan_status] || 'bg-slate-800 text-slate-300'
                }`}
              >
                {report.scan_status}
              </span>
              {s.http_status && (
                <span className="rounded-full bg-slate-800 px-2.5 py-0.5 font-mono text-[11px] text-slate-300">
                  HTTP {s.http_status} {s.http_version || ''}
                </span>
              )}
              <span className="rounded-full bg-slate-800 px-2.5 py-0.5 font-mono text-[11px] text-slate-400">
                {formatDuration(report.duration_ms)}
              </span>
              <span className="rounded-full bg-slate-800 px-2.5 py-0.5 font-mono text-[11px] uppercase text-slate-300">
                {report.depth}
              </span>
              <span className="rounded-full bg-slate-800 px-2.5 py-0.5 font-mono text-[11px] text-slate-400">
                {formatDateTime(report.completed_at || report.created_at)}
              </span>
            </div>
            {finalSafeUrl && (
              <a
                href={finalSafeUrl}
                target="_blank"
                rel="noreferrer noopener"
                className="mt-1 inline-flex items-center gap-1 break-all font-mono text-xs text-cyan-400 hover:underline"
              >
                <span>{finalSafeUrl}</span>
                <ExternalLink className="h-3 w-3 shrink-0" />
              </a>
            )}
            {s.title && <p className="mt-1 text-xs text-slate-400">{s.title}</p>}
          </div>

          <div className="grid grid-cols-3 gap-2 sm:flex sm:gap-3">
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 px-3.5 py-2 text-center">
              <div className="text-lg font-bold text-cyan-300">{s.technology_count}</div>
              <div className="text-[10px] uppercase tracking-wide text-slate-400">Tech Found</div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 px-3.5 py-2 text-center">
              <div className="text-lg font-bold text-emerald-300">
                {s.security_score}{' '}
                <span className="text-xs font-semibold text-slate-400">({s.security_grade})</span>
              </div>
              <div className="text-[10px] uppercase tracking-wide text-slate-400">Sec Score</div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 px-3.5 py-2 text-center">
              <div className="text-lg font-bold text-indigo-300">{s.unmatched_domains_count}</div>
              <div className="text-[10px] uppercase tracking-wide text-slate-400">Unmatched</div>
            </div>
          </div>
        </div>

        {/* Status Badges Row */}
        <div className="mt-4 flex flex-wrap gap-2">
          <div
            className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs ${
              report.challenge_detected.length
                ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                : 'border-slate-800 bg-slate-950 text-slate-300'
            }`}
          >
            <Shield className="h-3.5 w-3.5" />
            <span>
              Anti-bot:{' '}
              {report.challenge_detected.length
                ? report.challenge_detected.join(', ')
                : 'None detected'}
            </span>
          </div>

          <div
            className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs ${
              s.bypass_succeeded || report.bypass_succeeded
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                : 'border-slate-800 bg-slate-950 text-slate-300'
            }`}
          >
            <Shield className="h-3.5 w-3.5" />
            <span>Bypass: {bypassLabel}</span>
          </div>

          <div
            className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs ${
              report.cart_probe_result.status === 'checkout_reached'
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                : 'border-slate-800 bg-slate-950 text-slate-300'
            }`}
          >
            <ShoppingCart className="h-3.5 w-3.5" />
            <span>Cart Probe: {report.cart_probe_result.status}</span>
          </div>
        </div>

        {report.warnings.length > 0 && (
          <div className="mt-3 space-y-1 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
            {report.warnings.map((w, i) => (
              <div key={i} className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{w}</span>
              </div>
            ))}
          </div>
        )}

        {Object.keys(report.tier_errors).length > 0 && (
          <div className="mt-3 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
            <div className="font-semibold">Isolated tier errors (remaining tiers succeeded):</div>
            <ul className="mt-1 list-inside list-disc space-y-0.5 font-mono text-[11px]">
              {Object.entries(report.tier_errors).map(([k, v]) => (
                <li key={k}>
                  {k}: {v}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap gap-1.5 rounded-xl border border-slate-800 bg-slate-900/70 p-1">
        {tabs.map((t) => {
          const Icon = t.icon
          const active = tab === t.id
          return (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium transition ${
                active
                  ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/30'
                  : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              <span>{t.label}</span>
              {typeof t.badge === 'number' && (
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                  {t.badge}
                </span>
              )}
            </button>
          )
        })}
      </div>

      {/* Tab Content */}
      {tab === 'tech' && (
        <div className="space-y-4">
          {/* Platform Insights (WordPress plugins/themes, Shopify apps, Next.js router, OIDC, Apple Pay) */}
          {report.platform_insights && Object.keys(report.platform_insights).length > 0 && (
            <div className="rounded-2xl border border-cyan-500/20 bg-cyan-500/5 p-4">
              <h3 className="mb-2 text-sm font-semibold text-cyan-200">Platform Insights</h3>
              <div className="grid gap-3 text-xs md:grid-cols-2">
                {(() => {
                  const ps = report.platform_insights?.payment_summary as {
                    active_providers?: string[]
                    domain_verified_providers?: string[]
                    bundled_or_csp_only?: ({ name: string; reason: string } | string)[]
                    bundled_or_badge_only?: string[]
                    payment_forms_count?: number
                  } | undefined
                  const bundledList = (ps?.bundled_or_csp_only || []).map((x) =>
                    typeof x === 'string' ? { name: x, reason: 'Not observed live' } : x
                  )
                  const hasAny =
                    (ps?.active_providers?.length || 0) > 0 ||
                    (ps?.domain_verified_providers?.length || 0) > 0 ||
                    bundledList.length > 0 ||
                    (ps?.bundled_or_badge_only?.length || 0) > 0
                  if (!ps || !hasAny) return null
                  return (
                    <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-2.5 md:col-span-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="font-semibold text-slate-200">Payment Gateways Breakdown</div>
                        {typeof ps.payment_forms_count === 'number' && ps.payment_forms_count > 0 && (
                          <span className="font-mono text-[10px] text-slate-400">
                            {ps.payment_forms_count} payment form(s) inspected
                          </span>
                        )}
                      </div>
                      {ps.active_providers && ps.active_providers.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                          <span className="text-[10px] uppercase tracking-wide text-emerald-400">Confirmed Active:</span>
                          {ps.active_providers.map((p) => (
                            <span key={p} className="rounded-full border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                              {p}
                            </span>
                          ))}
                        </div>
                      )}
                      {ps.domain_verified_providers && ps.domain_verified_providers.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                          <span className="text-[10px] uppercase tracking-wide text-cyan-400">Domain Verified:</span>
                          {ps.domain_verified_providers.map((p) => (
                            <span key={p} className="rounded-full border border-cyan-500/30 bg-cyan-500/15 px-2 py-0.5 text-[11px] text-cyan-200">
                              {p}
                            </span>
                          ))}
                        </div>
                      )}
                      {bundledList.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                          <span className="text-[10px] uppercase tracking-wide text-amber-400">CSP Whitelisted / Bundled (not observed live):</span>
                          {bundledList.map((item) => (
                            <span
                              key={item.name}
                              title={item.reason}
                              className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-200"
                            >
                              {item.name}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  )
                })()}
                {Boolean(report.platform_insights.apple_pay_verified_domain) && (
                  <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-2.5 text-emerald-300">
                    Apple Pay domain association file detected (<code>/.well-known/apple-developer-merchantid-domain-association</code>)
                  </div>
                )}
                {(() => {
                  const eo = report.platform_insights?.edge_vs_origin as {
                    edge?: string[]
                    origin?: string[]
                    server_timing?: string | null
                  } | undefined
                  if (!eo || (!eo.edge?.length && !eo.origin?.length && !eo.server_timing)) return null
                  return (
                    <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-2.5 md:col-span-2">
                      <div className="font-semibold text-slate-200">Edge vs Origin Architecture</div>
                      <div className="mt-1.5 grid gap-2 text-[11px] sm:grid-cols-2">
                        {eo.edge && eo.edge.length > 0 && (
                          <div>
                            <span className="text-[10px] uppercase tracking-wide text-cyan-400">Edge (CDN / WAF): </span>
                            <span className="font-mono text-slate-200">{eo.edge.join(', ')}</span>
                          </div>
                        )}
                        {eo.origin && eo.origin.length > 0 && (
                          <div>
                            <span className="text-[10px] uppercase tracking-wide text-indigo-400">Origin Hints: </span>
                            <span className="break-all font-mono text-slate-200">{eo.origin.join(', ')}</span>
                          </div>
                        )}
                      </div>
                      {eo.server_timing && (
                        <div className="mt-1 truncate font-mono text-[10px] text-slate-500">
                          Server-Timing: {eo.server_timing}
                        </div>
                      )}
                    </div>
                  )
                })()}
                {(() => {
                  const wp = report.platform_insights?.wordpress as { themes?: string[]; plugins?: { slug: string; version?: string | null }[]; rest_namespaces?: string[] } | undefined
                  if (!wp) return null
                  return (
                    <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-2.5">
                      <div className="font-semibold text-slate-200">WordPress Deep Fingerprint</div>
                      {wp.themes && wp.themes.length > 0 && (
                        <div className="mt-1 text-slate-400">Themes: <span className="font-mono text-cyan-300">{wp.themes.join(', ')}</span></div>
                      )}
                      {wp.plugins && wp.plugins.length > 0 && (
                        <div className="mt-1 flex flex-wrap gap-1">
                          {wp.plugins.slice(0, 20).map((pl) => (
                            <span key={pl.slug} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-200">
                              {pl.slug}{pl.version ? ` v${pl.version}` : ''}
                            </span>
                          ))}
                        </div>
                      )}
                      {wp.rest_namespaces && wp.rest_namespaces.length > 0 && (
                        <div className="mt-1 break-all font-mono text-[10px] text-slate-500">
                          REST: {wp.rest_namespaces.slice(0, 10).join(', ')}
                        </div>
                      )}
                    </div>
                  )
                })()}
                {(() => {
                  const sh = report.platform_insights?.shopify as { shop?: string; theme_name?: string; currency?: string; apps?: string[] } | undefined
                  if (!sh) return null
                  return (
                    <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-2.5">
                      <div className="font-semibold text-slate-200">Shopify Deep Fingerprint</div>
                      <div className="mt-1 font-mono text-[11px] text-slate-400">
                        {sh.theme_name ? `Theme: ${sh.theme_name}` : ''}
                        {sh.currency ? ` • Currency: ${sh.currency}` : ''}
                      </div>
                      {sh.apps && sh.apps.length > 0 && (
                        <div className="mt-1 flex flex-wrap gap-1">
                          {sh.apps.map((app) => (
                            <span key={app} className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-emerald-300">{app}</span>
                          ))}
                        </div>
                      )}
                    </div>
                  )
                })()}
                {(() => {
                  const nx = report.platform_insights?.nextjs as { router_type?: string; build_id?: string; locales?: string[] } | undefined
                  if (!nx) return null
                  return (
                    <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-2.5">
                      <div className="font-semibold text-slate-200">Next.js Fingerprint</div>
                      <div className="mt-1 font-mono text-[11px] text-slate-300">
                        Router: <span className="text-cyan-300">{nx.router_type || 'Unknown'}</span>
                        {nx.build_id ? ` • Build: ${nx.build_id}` : ''}
                      </div>
                    </div>
                  )
                })()}
                {(() => {
                  const oidc = report.platform_insights?.oidc_auth as { provider?: string; issuer?: string } | undefined
                  if (!oidc) return null
                  return (
                    <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-2.5">
                      <div className="font-semibold text-slate-200">OIDC / Auth Provider</div>
                      <div className="mt-1 font-mono text-[11px] text-cyan-300">{oidc.provider}</div>
                      <div className="break-all font-mono text-[10px] text-slate-400">{oidc.issuer}</div>
                    </div>
                  )
                })()}
              </div>
            </div>
          )}

          {/* TLS & Security Headers summary card (details in Network tab) */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-white">TLS &amp; Security Headers</h3>
              <button
                onClick={() => setTab('network')}
                className="rounded-lg border border-slate-700 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
              >
                Details in Network tab
              </button>
            </div>
            <div className="mt-2 flex flex-wrap gap-x-5 gap-y-1 font-mono text-[11px] text-slate-300">
              <span>
                TLS: {report.tls?.tls_version || '—'}
                {report.tls?.issuer_org ? ` • ${report.tls.issuer_org}` : report.tls?.issuer_cn ? ` • ${report.tls.issuer_cn}` : ''}
              </span>
              <span>
                Expires: {report.tls?.not_after ? report.tls.not_after.slice(0, 10) : '—'}
                {report.tls?.days_until_expiry != null ? ` (${report.tls.days_until_expiry}d)` : ''}
              </span>
              <span>
                Security headers: {report.security_headers.present_count}/
                {report.security_headers.total_checked} present • Score {report.security_headers.score}/
                100 ({report.security_headers.grade})
              </span>
            </div>
          </div>

          {Object.keys(report.technologies_by_group).length === 0 &&
          (report.technologies?.length ?? 0) === 0 ? (
            <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
              No technologies matched rules. Check the Unknown / Unmatched SDKs tab for raw third-party signals.
            </div>
          ) : (
            <div className="grid gap-4 lg:grid-cols-2">
              {(Object.keys(report.technologies_by_group).length > 0
                ? Object.entries(report.technologies_by_group)
                : Object.entries(
                    (report.technologies || []).reduce<Record<string, TechMatch[]>>((acc, t) => {
                      const g = t.display_group || 'Other'
                      acc[g] = [...(acc[g] || []), t]
                      return acc
                    }, {})
                  )
              ).map(([group, items]) => (
                <div
                  key={group}
                  className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4"
                >
                  <div className="mb-3 flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-white">{group}</h3>
                    <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                      {items.length}
                    </span>
                  </div>
                  <div className="space-y-2">
                    {items.map((tech) => (
                      <TechCard key={tech.name} tech={tech} />
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Collapsed by default: CSP Whitelisted / Bundled-only candidates */}
          {(report.unmatched_signals.csp_or_bundled_candidates?.length || 0) > 0 && (
            <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-4">
              <button
                type="button"
                onClick={() => setShowCandidates((v) => !v)}
                className="flex w-full items-center justify-between gap-2 text-left"
              >
                <div className="flex items-center gap-2">
                  {showCandidates ? (
                    <ChevronDown className="h-4 w-4 text-slate-400" />
                  ) : (
                    <ChevronRight className="h-4 w-4 text-slate-400" />
                  )}
                  <h3 className="text-sm font-semibold text-slate-300">
                    CSP Whitelisted / Bundled Only (Not observed live)
                  </h3>
                  <span className="rounded-full bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] text-amber-300">
                    {report.unmatched_signals.csp_or_bundled_candidates!.length}
                  </span>
                </div>
                <span className="text-[11px] text-slate-500">
                  {showCandidates ? 'Hide' : 'Click to inspect'}
                </span>
              </button>
              {showCandidates && (
                <div className="mt-3 grid gap-2 md:grid-cols-2">
                  {report.unmatched_signals.csp_or_bundled_candidates!.map((c) => (
                    <div
                      key={`${c.display_group}:${c.name}`}
                      className="rounded-xl border border-slate-800 bg-slate-950/70 p-2.5 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-1">
                        <span className="font-semibold text-slate-200">{c.name}</span>
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">
                          {c.display_group}
                        </span>
                      </div>
                      <div className="mt-1 text-[11px] text-amber-300/90">{c.reason}</div>
                      {c.evidence && c.evidence[0] && (
                        <div className="mt-1 truncate font-mono text-[10px] text-slate-500">
                          {c.evidence[0].value_snippet}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {tab === 'unknown' && (
        <div className="space-y-4">
          {ruleMsg && (
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300">
              {ruleMsg}
            </div>
          )}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <h3 className="mb-3 text-sm font-semibold text-white">
              Unmatched Third-Party Domains ({report.unmatched_signals.unmatched_third_party_domains.length})
            </h3>
            {report.unmatched_signals.unmatched_third_party_domains.length === 0 ? (
              <p className="text-xs text-slate-400">No unmatched third-party domains captured.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
                    <tr>
                      <th className="py-2 pr-4">Apex Domain</th>
                      <th className="py-2 pr-4">Likely Role</th>
                      <th className="py-2 pr-4">Resource Types</th>
                      <th className="py-2 pr-4">Calls</th>
                      <th className="py-2 pr-4">Sample URL</th>
                      <th className="py-2 text-right">Rule</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {report.unmatched_signals.unmatched_third_party_domains.map((d) => (
                      <tr key={d.domain} className="hover:bg-slate-800/30">
                        <td className="py-2 pr-4 font-mono">
                          <div className="font-medium text-cyan-300">{d.domain}</div>
                          {d.subdomains && d.subdomains.length > 1 && (
                            <div className="max-w-[200px] truncate text-[10px] text-slate-500">
                              {d.subdomains.join(', ')}
                            </div>
                          )}
                        </td>
                        <td className="py-2 pr-4">
                          <span className="rounded bg-indigo-500/15 px-2 py-0.5 text-[10px] font-medium text-indigo-300">
                            {d.probable_category || 'Unknown'}
                          </span>
                        </td>
                        <td className="py-2 pr-4">
                          <div className="flex flex-wrap gap-1">
                            {d.resource_types.map((rt) => (
                              <span key={rt} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                                {rt}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td className="py-2 pr-4 font-mono text-slate-300">{d.request_count}</td>
                        <td className="max-w-xs py-2 pr-4 font-mono text-[11px] text-slate-400">
                          {(d.sample_urls || []).slice(0, 2).map((u) => {
                            const safe = safeExternalUrl(u)
                            return safe ? (
                              <a key={u} href={safe} target="_blank" rel="noreferrer noopener" className="block truncate text-cyan-400 hover:underline">
                                {u}
                              </a>
                            ) : (
                              <span key={u} className="block truncate">{u}</span>
                            )
                          })}
                        </td>
                        <td className="py-2 text-right">
                          <button
                            type="button"
                            onClick={() => {
                              setPromoteDomain(d.domain)
                              setRuleName(d.domain.split('.')[0])
                              setRuleMsg(null)
                              const prob = (d.probable_category || '').toLowerCase()
                              if (prob.includes('payment')) setRuleCategory('Payment Providers')
                              else if (prob.includes('anti-bot') || prob.includes('captcha')) setRuleCategory('Anti-bot & CAPTCHA')
                              else if (prob.includes('cdn')) setRuleCategory('CDN / WAF')
                              else if (prob.includes('auth')) setRuleCategory('DNS / Hosting / Email')
                              else setRuleCategory('Analytics & Chat')
                            }}
                            className="whitespace-nowrap rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2 py-1 text-[10px] font-medium text-cyan-300 hover:bg-cyan-500/20"
                          >
                            + Add Rule
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
              <h3 className="mb-3 text-sm font-semibold text-white">Interesting Unmatched Headers</h3>
              {report.unmatched_signals.interesting_headers.length === 0 ? (
                <p className="text-xs text-slate-400">None.</p>
              ) : (
                <div className="space-y-1.5 font-mono text-xs">
                  {report.unmatched_signals.interesting_headers.map((h, i) => (
                    <div key={i} className="rounded-lg bg-slate-950 p-2">
                      <span className="text-cyan-300">{h.name}:</span>{' '}
                      <span className="break-all text-slate-300">{h.value}</span>
                      {h.page_url && (
                        <div className="mt-0.5 truncate text-[10px] text-slate-500">{h.page_url}</div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
              <h3 className="mb-3 text-sm font-semibold text-white">Unmatched Cookies</h3>
              {report.unmatched_signals.interesting_cookies.length === 0 ? (
                <p className="text-xs text-slate-400">None.</p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {report.unmatched_signals.interesting_cookies.map((c, i) => (
                    <span
                      key={i}
                      title={`${c.page_url || ''}${c.secure ? ' • Secure' : ''}${c.http_only ? ' • HttpOnly' : ''}`}
                      className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1 font-mono text-xs text-slate-200"
                    >
                      {c.name}
                      {c.secure && <span className="ml-1 text-[10px] text-emerald-400">Secure</span>}
                      {c.http_only && <span className="ml-1 text-[10px] text-cyan-400">HttpOnly</span>}
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Collapsed by default: CSP-Only Whitelisted Domains */}
          {(report.unmatched_signals.csp_only_domains?.length || 0) > 0 && (
            <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-4">
              <button
                type="button"
                onClick={() => setShowCspDomains((v) => !v)}
                className="flex w-full items-center justify-between gap-2 text-left"
              >
                <div className="flex items-center gap-2">
                  {showCspDomains ? (
                    <ChevronDown className="h-4 w-4 text-slate-400" />
                  ) : (
                    <ChevronRight className="h-4 w-4 text-slate-400" />
                  )}
                  <h3 className="text-sm font-semibold text-slate-300">
                    CSP-Only Whitelisted Domains (Never requested by browser)
                  </h3>
                  <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                    {report.unmatched_signals.csp_only_domains!.length}
                  </span>
                </div>
                <span className="text-[11px] text-slate-500">
                  {showCspDomains ? 'Hide' : 'Click to inspect'}
                </span>
              </button>
              {showCspDomains && (
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {report.unmatched_signals.csp_only_domains!.map((d) => (
                    <span
                      key={d.domain}
                      title={(d.resource_types || []).join(', ')}
                      className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1 font-mono text-[11px] text-slate-400"
                    >
                      {d.domain}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {tab === 'crawl' && (
        <div className="space-y-4">
          {/* Cart Probe Timeline */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-white">
                Safe Cart Probe Timeline
              </h3>
              <span className="rounded-full border border-slate-700 bg-slate-950 px-2.5 py-0.5 text-[11px] font-medium text-cyan-300">
                {report.cart_probe_result.status}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">{report.cart_probe_result.reason}</p>
            <div className="mt-2 space-y-0.5 font-mono text-[11px] text-slate-400">
              {report.cart_probe_result.product_url && (
                <div>Product: <span className="text-cyan-300">{report.cart_probe_result.product_url}</span></div>
              )}
              {report.cart_probe_result.cart_url && (
                <div>Cart: <span className="text-cyan-300">{report.cart_probe_result.cart_url}</span></div>
              )}
              {report.cart_probe_result.checkout_url && (
                <div>Checkout: <span className="text-cyan-300">{report.cart_probe_result.checkout_url}</span></div>
              )}
              {report.cart_probe_result.signals_captured && (
                <div>
                  Signals captured: {Object.entries(report.cart_probe_result.signals_captured)
                    .map(([k, v]) => `${k}=${v}`)
                    .join(' • ')}
                </div>
              )}
            </div>
            {report.cart_probe_result.hard_stop_triggered && (
              <div className="mt-2 inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs text-emerald-300">
                <CheckCircle2 className="h-3.5 w-3.5" />
                <span>Hard Stop enforced — no order placed, no payment data sent.</span>
              </div>
            )}
            {report.cart_probe_result.steps.length > 0 && (
              <div className="mt-3 space-y-2 border-l-2 border-slate-800 pl-4">
                {report.cart_probe_result.steps.map((st, idx) => (
                  <div key={idx} className="relative rounded-lg bg-slate-950 p-2.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-200">{st.step}</span>
                      <span className="font-mono text-[10px] uppercase text-slate-400">
                        {st.status} • {formatDateTime(st.timestamp)}
                      </span>
                    </div>
                    <p className="mt-0.5 text-slate-400">{st.detail}</p>
                    {st.url && <p className="mt-0.5 break-all font-mono text-[10px] text-slate-500">{st.url}</p>}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Screenshots Gallery */}
          {report.screenshots.length > 0 && (
            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
              <h3 className="mb-3 text-sm font-semibold text-white">Screenshots</h3>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {report.screenshots.map((shot) => {
                  const src = api.screenshotUrl(report.id, shot.filename)
                  return (
                    <button
                      key={shot.filename}
                      onClick={() => setLightbox({ url: src, label: shot.label })}
                      className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950 text-left transition hover:border-cyan-500/50"
                    >
                      <img
                        src={src}
                        alt={shot.label}
                        className="h-40 w-full object-cover object-top"
                        onError={(e) => {
                          ;(e.currentTarget as HTMLImageElement).style.display = 'none'
                        }}
                      />
                      <div className="p-2 text-xs text-slate-300">{shot.label}</div>
                    </button>
                  )
                })}
              </div>
            </div>
          )}

          {/* Crawled Pages Table */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <h3 className="mb-3 text-sm font-semibold text-white">
              Crawled Pages ({report.crawled_pages.length})
            </h3>
            {report.crawled_pages.length === 0 ? (
              <p className="text-xs text-slate-400">No headless browser pages crawled (fast mode).</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
                    <tr>
                      <th className="py-2 pr-3">Label</th>
                      <th className="py-2 pr-3">URL</th>
                      <th className="py-2 pr-3">HTTP</th>
                      <th className="py-2 pr-3">Scripts / Iframes / Reqs</th>
                      <th className="py-2 pr-3">Title / Challenge / Error</th>
                      <th className="py-2">Time</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {report.crawled_pages.map((p, idx) => (
                      <tr key={idx}>
                        <td className="py-2 pr-3 font-mono text-cyan-300">{p.label}</td>
                        <td className="max-w-sm truncate py-2 pr-3 font-mono text-[11px] text-slate-300">
                          {(() => {
                            const safe = safeExternalUrl(p.final_url || p.url)
                            return safe ? (
                              <a href={safe} target="_blank" rel="noreferrer noopener" className="hover:underline">{p.final_url || p.url}</a>
                            ) : (
                              p.final_url || p.url
                            )
                          })()}
                        </td>
                        <td className="py-2 pr-3 font-mono text-slate-300">{p.status_code ?? '—'}</td>
                        <td className="py-2 pr-3 font-mono text-slate-400">
                          {p.scripts_count} / {p.iframes_count} / {p.network_requests_count}
                        </td>
                        <td className="max-w-xs py-2 pr-3 text-[11px] text-slate-400">
                          {p.title && <div className="truncate">{p.title}</div>}
                          {(p.challenge_detected || []).length > 0 && (
                            <div className="text-amber-300">{p.challenge_detected.join(', ')}</div>
                          )}
                          {p.error && <div className="truncate text-rose-300">{p.error}</div>}
                        </td>
                        <td className="py-2 font-mono text-slate-400">{formatDuration(p.duration_ms)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'network' && (
        <div className="space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            {/* Security Headers */}
            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
              <div className="mb-3 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white">Security Headers</h3>
                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-emerald-300">
                  {report.security_headers.score}/100 ({report.security_headers.grade}) •{' '}
                  {report.security_headers.present_count}/{report.security_headers.total_checked} present
                </span>
              </div>
              <div className="space-y-2">
                {Object.entries(report.security_headers.headers).map(([name, info]) => (
                  <div key={name} className="rounded-lg border border-slate-800 bg-slate-950 p-2 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-slate-200">{name}</span>
                      {info.present ? (
                        <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                      ) : (
                        <XCircle className="h-4 w-4 text-rose-400" />
                      )}
                    </div>
                    {info.value && (
                      <div className="mt-1 break-all font-mono text-[11px] text-slate-400">
                        {info.value}
                      </div>
                    )}
                    <div className="mt-1 font-mono text-[10px] text-slate-500">
                      weight {info.effective_weight ?? info.weight}/{info.weight}
                      {info.note ? ` • ${info.note}` : ''}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* TLS & Favicon */}
            <div className="space-y-4">
              <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
                <h3 className="mb-3 text-sm font-semibold text-white">TLS Certificate</h3>
                {report.tls ? (
                  <dl className="space-y-1.5 text-xs">
                    <div className="flex justify-between gap-2">
                      <dt className="text-slate-400">Protocol</dt>
                      <dd className="font-mono text-slate-200">{report.tls.tls_version || '—'}</dd>
                    </div>
                    <div className="flex justify-between gap-2">
                      <dt className="text-slate-400">Issuer</dt>
                      <dd className="truncate font-mono text-slate-200">{report.tls.issuer_org || report.tls.issuer_cn || report.tls.issuer || '—'}</dd>
                    </div>
                    <div className="flex justify-between gap-2">
                      <dt className="text-slate-400">Expires</dt>
                      <dd className="font-mono text-slate-200">
                        {report.tls.not_after ? report.tls.not_after.slice(0, 10) : '—'}
                        {report.tls.days_until_expiry != null && ` (${report.tls.days_until_expiry}d)`}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-2">
                      <dt className="text-slate-400">SAN Count</dt>
                      <dd className="font-mono text-slate-200">{report.tls.san?.length || 0}</dd>
                    </div>
                    <div className="flex justify-between gap-2">
                      <dt className="text-slate-400">Cipher</dt>
                      <dd className="truncate font-mono text-slate-200">{report.tls.cipher || '—'}</dd>
                    </div>
                    <div className="flex justify-between gap-2">
                      <dt className="text-slate-400">Subject</dt>
                      <dd className="truncate font-mono text-slate-200">{report.tls.subject || '—'}</dd>
                    </div>
                    <div className="flex justify-between gap-2">
                      <dt className="text-slate-400">Valid From</dt>
                      <dd className="font-mono text-slate-200">{report.tls.not_before ? report.tls.not_before.slice(0, 10) : '—'}</dd>
                    </div>
                    <div className="flex justify-between gap-2">
                      <dt className="text-slate-400">Verified / In-period</dt>
                      <dd className="font-mono text-slate-200">
                        {report.tls.verified == null ? '—' : String(report.tls.verified)} /{' '}
                        {report.tls.within_validity_period == null ? '—' : String(report.tls.within_validity_period)}
                      </dd>
                    </div>
                    {report.tls.host && (
                      <div className="flex justify-between gap-2">
                        <dt className="text-slate-400">Host:Port</dt>
                        <dd className="font-mono text-slate-200">{report.tls.host}:{report.tls.port ?? '—'}</dd>
                      </div>
                    )}
                    {report.tls.error && (
                      <div className="break-all text-[11px] text-rose-300">{report.tls.error}</div>
                    )}
                    {(report.tls.san || []).length > 0 && (
                      <div className="max-h-28 overflow-auto pt-1">
                        <div className="text-slate-400">SANs</div>
                        <div className="break-all font-mono text-[10px] text-slate-300">
                          {report.tls.san!.join(', ')}
                        </div>
                      </div>
                    )}
                  </dl>
                ) : (
                  <p className="text-xs text-slate-400">No TLS data.</p>
                )}
              </div>

              {report.favicon?.found && (
                <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
                  <h3 className="mb-2 text-sm font-semibold text-white">Favicon Fingerprint</h3>
                  <div className="font-mono text-xs text-slate-300">
                    MMH3 Hash: <span className="text-cyan-300">{report.favicon.mmh3_hash}</span>
                  </div>
                  <div className="mt-1 break-all font-mono text-[11px] text-slate-400">
                    {report.favicon.url} ({report.favicon.size_bytes} bytes)
                  </div>
                </div>
              )}

              {/* Read-only Probes */}
              <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
                <h3 className="mb-2 text-sm font-semibold text-white">Read-only Probes</h3>
                <div className="flex flex-wrap gap-1.5">
                  {report.probes.map((pr) => (
                    <span
                      key={pr.path}
                      title={`${pr.content_type || ''} ${pr.error || ''} ${pr.snippet || ''}`.trim()}
                      className={`rounded-lg border px-2 py-1 font-mono text-[11px] ${
                        pr.found
                          ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                          : 'border-slate-800 bg-slate-950 text-slate-500'
                      }`}
                    >
                      {pr.path} ({pr.status_code ?? 'err'})
                    </span>
                  ))}
                </div>
                {report.probes.filter((pr) => pr.found || pr.error).length > 0 && (
                  <div className="mt-2 space-y-1 font-mono text-[10px] text-slate-400">
                    {report.probes
                      .filter((pr) => pr.found || pr.error)
                      .map((pr) => (
                        <div key={pr.path} className="break-all">
                          <span className="text-cyan-300">{pr.path}</span> {pr.content_type || ''}
                          {pr.snippet ? ` — ${pr.snippet}` : ''}
                          {pr.error ? ` — error: ${pr.error}` : ''}
                        </div>
                      ))}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* DNS Records */}
          {report.dns && (
            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
              <h3 className="mb-3 text-sm font-semibold text-white">DNS &amp; Cloud/ASN Attribution</h3>
              {report.dns.asn_matches.length > 0 && (
                <div className="mb-3 flex flex-wrap gap-2">
                  {report.dns.asn_matches.map((m, i) => (
                    <span key={i} className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 font-mono text-xs text-cyan-300">
                      {m.ip} → {m.provider} ({m.cidr}){m.asn ? ` • ${m.asn}` : ''}
                    </span>
                  ))}
                </div>
              )}
              <div className="mb-3 space-y-1 font-mono text-[11px] text-slate-300">
                {report.dns.apex_domain && <div>Apex: <span className="text-cyan-300">{report.dns.apex_domain}</span></div>}
                {report.dns.spf_services.length > 0 && (
                  <div>SPF services: <span className="text-cyan-300">{report.dns.spf_services.join(', ')}</span></div>
                )}
                {(report.dns.dmarc || []).length > 0 && (
                  <div className="break-all">DMARC: {report.dns.dmarc.join(' ')}</div>
                )}
                {(report.dns.dkim || []).length > 0 && (
                  <div className="break-all">
                    DKIM selectors: {report.dns.dkim!.map((d) => `${d.selector} (${d.records[0]?.slice(0, 60) || ''}…)`).join(' • ')}
                  </div>
                )}
                {report.dns.verification_tokens.length > 0 && (
                  <div>Verification: {report.dns.verification_tokens.map((t) => t.service).join(', ')}</div>
                )}
                {report.dns.inferred_providers.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {report.dns.inferred_providers.map((p, i) => (
                      <span key={i} title={p.source} className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-0.5 text-[10px] text-slate-300">
                        {p.provider} <span className="text-slate-500">({p.category})</span>
                      </span>
                    ))}
                  </div>
                )}
                {report.dns.error && <div className="text-rose-300">{report.dns.error}</div>}
              </div>
              <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
                {Object.entries(report.dns.records).map(([rtype, vals]) =>
                  vals.length > 0 ? (
                    <div key={rtype} className="rounded-lg border border-slate-800 bg-slate-950 p-2.5">
                      <div className="font-mono text-[11px] font-semibold text-cyan-300">{rtype}</div>
                      <ul className="mt-1 space-y-0.5 break-all font-mono text-[11px] text-slate-300">
                        {vals.slice(0, 8).map((v, idx) => (
                          <li key={idx}>{v}</li>
                        ))}
                      </ul>
                    </div>
                  ) : null
                )}
              </div>
            </div>
          )}

          {/* Redirect chain, response headers, cookies, robots/sitemap/security.txt */}
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
              <h3 className="mb-2 text-sm font-semibold text-white">Redirect Chain</h3>
              {report.redirect_chain.length === 0 ? (
                <p className="text-xs text-slate-400">No redirects.</p>
              ) : (
                <ol className="space-y-1 font-mono text-[11px] text-slate-300">
                  {report.redirect_chain.map((hop, i) => (
                    <li key={i} className="break-all">
                      <span className="text-cyan-300">{hop.status_code}</span> {hop.url} → {hop.location || '—'}
                    </li>
                  ))}
                </ol>
              )}
              <h3 className="mb-2 mt-4 text-sm font-semibold text-white">Cookies (final response)</h3>
              {report.cookies.length === 0 ? (
                <p className="text-xs text-slate-400">None captured.</p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {report.cookies.map((c, i) => (
                    <span key={i} className="rounded-lg border border-slate-800 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-slate-200">
                      {c.name}
                      {c.secure ? ' • Secure' : ''}
                      {c.http_only ? ' • HttpOnly' : ''}
                      {c.same_site ? ` • ${c.same_site}` : ''}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
              <h3 className="mb-2 text-sm font-semibold text-white">Response Headers</h3>
              <details>
                <summary className="cursor-pointer text-xs text-cyan-300">
                  Show all {Object.keys(report.response_headers).length} headers
                </summary>
                <div className="mt-2 max-h-64 space-y-0.5 overflow-auto font-mono text-[11px] text-slate-300">
                  {Object.entries(report.response_headers).map(([k, v]) => (
                    <div key={k} className="break-all">
                      <span className="text-cyan-300">{k}:</span> {v}
                    </div>
                  ))}
                </div>
              </details>
              <h3 className="mb-2 mt-4 text-sm font-semibold text-white">robots.txt / sitemap.xml / security.txt</h3>
              <div className="space-y-2 text-[11px]">
                {report.robots_txt?.found ? (
                  <details>
                    <summary className="cursor-pointer text-cyan-300">robots.txt ({report.robots_txt.length} bytes)</summary>
                    <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-slate-950 p-2 font-mono text-slate-300">
                      {report.robots_txt.preview || (report.robots_txt.disallows || []).map((d) => `Disallow: ${d}`).join('\n')}
                    </pre>
                  </details>
                ) : (
                  <p className="text-slate-500">robots.txt: not found</p>
                )}
                {report.sitemap_xml?.found ? (
                  <div className="text-slate-300">
                    sitemap.xml: {report.sitemap_xml.url_count} URLs
                    {(report.sitemap_xml.urls || []).slice(0, 3).map((u) => (
                      <div key={u} className="truncate font-mono text-[10px] text-slate-500">{u}</div>
                    ))}
                  </div>
                ) : (
                  <p className="text-slate-500">sitemap.xml: not found</p>
                )}
                {report.security_txt?.found ? (
                  <details>
                    <summary className="cursor-pointer text-cyan-300">security.txt</summary>
                    <pre className="mt-1 max-h-32 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-slate-950 p-2 font-mono text-slate-300">
                      {report.security_txt.preview}
                    </pre>
                  </details>
                ) : (
                  <p className="text-slate-500">security.txt: not found</p>
                )}
              </div>
            </div>
          </div>

          {/* Network Requests */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-white">
                Captured Network Requests ({filteredNetwork.length})
              </h3>
              <input
                type="text"
                value={netFilter}
                onChange={(e) => setNetFilter(e.target.value)}
                placeholder="Filter URL, domain, or type…"
                className="w-60 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div className="max-h-96 overflow-auto">
              <table className="w-full text-left font-mono text-[11px]">
                <thead className="sticky top-0 bg-slate-900 text-slate-400">
                  <tr>
                    <th className="py-1.5 pr-3">Method</th>
                    <th className="py-1.5 pr-3">Status</th>
                    <th className="py-1.5 pr-3">Type</th>
                    <th className="py-1.5 pr-3">MIME</th>
                    <th className="py-1.5">URL</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {filteredNetwork.map((req, idx) => {
                    const safe = safeExternalUrl(req.url)
                    return (
                      <tr key={idx}>
                        <td className="py-1.5 pr-3 text-slate-300">{req.method || 'GET'}</td>
                        <td className={`py-1.5 pr-3 ${req.failed ? 'text-rose-300' : 'text-slate-300'}`}>
                          {req.failed ? 'FAILED' : (req.status ?? '—')}
                        </td>
                        <td className="py-1.5 pr-3 text-cyan-300">{req.resource_type}</td>
                        <td className="max-w-[180px] truncate py-1.5 pr-3 text-slate-400">{req.mime_type || '—'}</td>
                        <td className="max-w-xl truncate py-1.5 text-slate-400">
                          {safe ? (
                            <a href={safe} target="_blank" rel="noreferrer noopener" className="hover:underline">{req.url}</a>
                          ) : (
                            req.url
                          )}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === 'raw' && (
        <div className="space-y-4">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="mb-2 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">cURL API Command</h3>
              <button
                onClick={() => copyText(curlSnippet)}
                className="flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
              >
                <Copy className="h-3.5 w-3.5" />
                <span>{copied ? 'Copied!' : 'Copy'}</span>
              </button>
            </div>
            <pre className="overflow-x-auto rounded-xl bg-slate-950 p-3 font-mono text-xs text-cyan-200">
              {curlSnippet}
            </pre>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <h3 className="mb-2 text-sm font-semibold text-white">Full Report JSON</h3>
            <pre className="max-h-[34rem] overflow-auto rounded-xl bg-slate-950 p-3 font-mono text-[11px] text-slate-300">
              {JSON.stringify(report, null, 2)}
            </pre>
          </div>
        </div>
      )}

      {promoteDomain && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-5 shadow-2xl">
            <h3 className="text-sm font-semibold text-white">Promote Domain to Custom Rules</h3>
            <p className="mt-1 font-mono text-xs text-cyan-300">{promoteDomain}</p>
            <div className="mt-3 space-y-2.5 text-xs">
              <div>
                <label className="mb-1 block text-slate-400">Technology Name</label>
                <input
                  type="text"
                  value={ruleName}
                  onChange={(e) => setRuleName(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Category</label>
                <select
                  value={ruleCategory}
                  onChange={(e) => setRuleCategory(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-white focus:border-cyan-500 focus:outline-none"
                >
                  <option>CMS &amp; E-commerce</option>
                  <option>Frontend</option>
                  <option>Backend &amp; Server</option>
                  <option>CDN / WAF</option>
                  <option>Anti-bot &amp; CAPTCHA</option>
                  <option>Payment Providers</option>
                  <option>Analytics &amp; Chat</option>
                  <option>DNS / Hosting / Email</option>
                </select>
              </div>
            </div>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setPromoteDomain(null)}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={ruleSaving || !ruleName.trim()}
                onClick={async () => {
                  setRuleSaving(true)
                  try {
                    const resp = await api.addCustomRule({
                      name: ruleName.trim(),
                      category: ruleCategory,
                      domain_pattern: promoteDomain,
                    })
                    setRuleMsg(`Saved custom rule "${resp.name}" (${resp.pattern}) — total rules: ${resp.rules.total_count}.`)
                    setPromoteDomain(null)
                  } catch (err) {
                    setRuleMsg(err instanceof Error ? err.message : 'Failed to save custom rule')
                    setPromoteDomain(null)
                  } finally {
                    setRuleSaving(false)
                  }
                }}
                className="rounded-lg bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
              >
                {ruleSaving ? 'Saving…' : 'Save & Reload'}
              </button>
            </div>
          </div>
        </div>
      )}

      {lightbox && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
          onClick={() => setLightbox(null)}
        >
          <div className="max-h-[90vh] max-w-5xl overflow-auto rounded-2xl border border-slate-700 bg-slate-900 p-3">
            <div className="mb-2 text-xs font-medium text-slate-200">{lightbox.label}</div>
            <img src={lightbox.url} alt={lightbox.label} className="max-h-[80vh] rounded-lg" />
          </div>
        </div>
      )}
    </div>
  )
}
