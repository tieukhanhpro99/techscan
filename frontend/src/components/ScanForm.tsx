import { useState, type FormEvent } from 'react'
import {
  Camera,
  ChevronDown,
  ChevronUp,
  Globe,
  Layers,
  Loader2,
  Radar,
  ShieldAlert,
  ShoppingCart,
} from 'lucide-react'
import type { ScanDepth, ScanRequestPayload, StealthMode } from '../types'

interface ScanFormProps {
  loading: boolean
  error?: string | null
  onSubmit: (payload: ScanRequestPayload) => void
}

const DEPTH_OPTIONS: { id: ScanDepth; label: string; desc: string }[] = [
  { id: 'fast', label: 'Fast', desc: 'Tier 1–2 (DNS, TLS, HTTP, probes)' },
  { id: 'standard', label: 'Standard', desc: 'Tier 1–3 (+ Playwright browser)' },
  { id: 'deep', label: 'Deep', desc: 'Tier 1–4 (+ multi-page crawl)' },
]

export function ScanForm({ loading, error, onSubmit }: ScanFormProps) {
  const [url, setUrl] = useState('')
  const [depth, setDepth] = useState<ScanDepth>('standard')
  const [maxPages, setMaxPages] = useState(8)
  const [useStealth, setUseStealth] = useState<StealthMode>('off')
  const [safeCartProbe, setSafeCartProbe] = useState(false)
  const [saveScreenshots, setSaveScreenshots] = useState(true)
  const [includeRaw, setIncludeRaw] = useState(false)
  const [showAdvanced, setShowAdvanced] = useState(false)
  const [proxyUrl, setProxyUrl] = useState('')
  const [showProxy, setShowProxy] = useState(false)
  const [localError, setLocalError] = useState<string | null>(null)

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    const trimmed = url.trim()
    if (!trimmed) return
    if (/\s/.test(trimmed)) {
      setLocalError('URL contains spaces — please enter a single URL.')
      return
    }
    setLocalError(null)
    onSubmit({
      url: trimmed,
      depth,
      max_pages: maxPages,
      use_stealth: useStealth,
      proxy_url: proxyUrl.trim() || undefined,
      safe_cart_probe: safeCartProbe,
      save_screenshots: saveScreenshots,
      include_raw: includeRaw,
    })
  }

  return (
    <div className="mx-auto max-w-4xl">
      <div className="mb-6 text-center">
        <h1 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">
          Deep Tech Stack Scanner
        </h1>
        <p className="mt-2 text-sm text-slate-400">
          5-tier reconnaissance: DNS/TLS, HTTP probes, Playwright DOM/network capture, safe cart-to-checkout SDK probe &amp; Wappalyzer + custom rules.
        </p>
      </div>

      <form
        onSubmit={handleSubmit}
        className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 shadow-2xl backdrop-blur sm:p-6"
      >
        {/* URL Input Row */}
        <div className="flex flex-col gap-3 sm:flex-row">
          <div className="relative flex-1">
            <Globe className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              required
              value={url}
              onChange={(e) => {
                setUrl(e.target.value)
                if (localError) setLocalError(null)
              }}
              placeholder="https://example.com or store.vn"
              className="w-full rounded-xl border border-slate-700 bg-slate-950 py-3 pl-10 pr-4 text-sm text-white placeholder-slate-500 transition focus:border-cyan-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
            />
          </div>
          <button
            type="submit"
            disabled={loading || !url.trim()}
            className="flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 px-6 py-3 text-sm font-semibold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Radar className="h-4 w-4" />}
            <span>{loading ? 'Starting…' : 'Scan'}</span>
          </button>
        </div>

        {(localError || error) && (
          <div className="mt-3 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-300">
            {localError || error}
          </div>
        )}

        {/* Depth Selection */}
        <div className="mt-5">
          <div className="mb-2 flex items-center gap-1.5 text-xs font-medium text-slate-400">
            <Layers className="h-3.5 w-3.5" />
            <span>Scan Depth</span>
          </div>
          <div className="grid gap-2.5 sm:grid-cols-3">
            {DEPTH_OPTIONS.map((opt) => {
              const selected = depth === opt.id
              return (
                <button
                  type="button"
                  key={opt.id}
                  onClick={() => setDepth(opt.id)}
                  className={`rounded-xl border p-3 text-left transition ${
                    selected
                      ? 'border-cyan-500/60 bg-cyan-500/10 ring-1 ring-cyan-500/30'
                      : 'border-slate-800 bg-slate-950/60 hover:border-slate-700'
                  }`}
                >
                  <div className={`text-sm font-semibold ${selected ? 'text-cyan-300' : 'text-slate-200'}`}>
                    {opt.label}
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-400">{opt.desc}</div>
                </button>
              )
            })}
          </div>
        </div>

        {/* Options Grid */}
        <div className="mt-5 grid gap-3 sm:grid-cols-2">
          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3 hover:border-slate-700">
            <input
              type="checkbox"
              checked={safeCartProbe}
              onChange={(e) => setSafeCartProbe(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-slate-900 accent-cyan-500"
            />
            <div>
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                <ShoppingCart className="h-3.5 w-3.5 text-emerald-400" />
                <span>Safe Cart Probe (Add to Cart → Checkout)</span>
              </div>
              <p className="mt-0.5 text-[11px] text-slate-400">
                Captures payment/CAPTCHA SDKs in cart &amp; checkout step 1. Hard-stops before placing any order.
                {depth === 'fast' && (
                  <span className="mt-0.5 block text-amber-300">
                    Note: ignored at Fast depth (Tier 1–2 only) — pick Standard/Deep to run it.
                  </span>
                )}
              </p>
            </div>
          </label>

          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3 hover:border-slate-700">
            <input
              type="checkbox"
              checked={saveScreenshots}
              onChange={(e) => setSaveScreenshots(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-slate-900 accent-cyan-500"
            />
            <div>
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                <Camera className="h-3.5 w-3.5 text-indigo-400" />
                <span>Save Screenshots (JPEG)</span>
              </div>
              <p className="mt-0.5 text-[11px] text-slate-400">
                Saves compact JPEG snapshots of landing, challenge, cart, and checkout step 1 pages.
              </p>
            </div>
          </label>
        </div>

        {/* Anti-bot Mode & Max Pages */}
        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          <div>
            <label className="mb-1 flex items-center gap-1.5 text-xs font-medium text-slate-400">
              <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
              <span>Anti-bot Bypass Mode</span>
            </label>
            <select
              value={useStealth}
              onChange={(e) => setUseStealth(e.target.value as StealthMode)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            >
              <option value="off">Off — Standard headless + challenge detection</option>
              <option value="auto">Auto — Retry with stealth browser if a challenge appears</option>
              <option value="on">On — Stealth browser from the start (Camoufox if available)</option>
            </select>
          </div>

          <div>
            <label className="mb-1 flex items-center justify-between text-xs font-medium text-slate-400">
              <span>Max Internal Pages (Deep mode)</span>
              <span className="font-mono text-cyan-300">{maxPages}</span>
            </label>
            <input
              type="range"
              min={1}
              max={20}
              value={maxPages}
              onChange={(e) => setMaxPages(Number(e.target.value))}
              className="mt-2 w-full accent-cyan-500"
            />
          </div>
        </div>

        {/* Advanced Collapsible */}
        <div className="mt-4 border-t border-slate-800 pt-3">
          <button
            type="button"
            onClick={() => setShowAdvanced((s) => !s)}
            className="flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-200"
          >
            {showAdvanced ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            <span>Advanced Options (Proxy, Raw Payload)</span>
          </button>

          {showAdvanced && (
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <div>
                <div className="mb-1 flex items-center justify-between text-xs text-slate-400">
                  <label>Proxy URL (optional HTTP / SOCKS5)</label>
                  <button
                    type="button"
                    onClick={() => setShowProxy((v) => !v)}
                    className="text-[11px] text-cyan-400 hover:underline"
                  >
                    {showProxy ? 'Hide' : 'Show'}
                  </button>
                </div>
                <input
                  type={showProxy ? 'text' : 'password'}
                  autoComplete="off"
                  value={proxyUrl}
                  onChange={(e) => setProxyUrl(e.target.value)}
                  placeholder="socks5://user:pass@host:1080"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <label className="flex cursor-pointer items-center gap-2.5 self-end rounded-xl border border-slate-800 bg-slate-950/60 px-3 py-2">
                <input
                  type="checkbox"
                  checked={includeRaw}
                  onChange={(e) => setIncludeRaw(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-600 bg-slate-900 accent-cyan-500"
                />
                <span className="text-xs text-slate-300">Include raw HTML preview &amp; JS globals</span>
              </label>
            </div>
          )}
        </div>
      </form>
    </div>
  )
}
