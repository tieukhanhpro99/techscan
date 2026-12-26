import { useCallback, useEffect, useState } from 'react'
import { CheckCircle2, Loader2, RefreshCw, Search, Server, XCircle } from 'lucide-react'
import { api } from '../api/client'
import type { HealthResponse, RuleCatalogResponse } from '../types'

interface RulesSystemPageProps {
  refreshKey?: number
}

export function RulesSystemPage({ refreshKey }: RulesSystemPageProps) {
  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [catalog, setCatalog] = useState<RuleCatalogResponse | null>(null)
  const [search, setSearch] = useState('')
  const [source, setSource] = useState('')
  const [syncing, setSyncing] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const [debouncedSearch, setDebouncedSearch] = useState('')
  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedSearch(search.trim()), 300)
    return () => window.clearTimeout(t)
  }, [search])

  const loadHealth = useCallback(async () => {
    try {
      setHealth(await api.getHealth())
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load system info')
    }
  }, [])

  const loadCatalog = useCallback(async () => {
    setError(null)
    try {
      setCatalog(await api.getRules(debouncedSearch, source))
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load rules')
    }
  }, [debouncedSearch, source])

  const load = useCallback(async () => {
    await Promise.all([loadHealth(), loadCatalog()])
  }, [loadHealth, loadCatalog])

  useEffect(() => {
    loadHealth()
  }, [loadHealth, refreshKey])

  useEffect(() => {
    loadCatalog()
  }, [loadCatalog])

  const [cleaning, setCleaning] = useState(false)
  const handleCleanup = async () => {
    setCleaning(true)
    setMessage(null)
    setError(null)
    try {
      const resp = await api.runCleanup()
      setMessage(
        `Retention cleanup done: removed ${resp.deleted_scans} scan(s) older than ${resp.retention_days} day(s).`
      )
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cleanup failed')
    } finally {
      setCleaning(false)
    }
  }

  const handleSync = async () => {
    setSyncing(true)
    setMessage(null)
    setError(null)
    try {
      const resp = await api.syncRules()
      setMessage(`Synced ${String((resp.meta as Record<string, unknown>).count ?? '')} community rules from GitHub. Custom overlay preserved.`)
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rule sync failed')
    } finally {
      setSyncing(false)
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white">Rules &amp; System Health</h2>
          <p className="text-xs text-slate-400">
            Two-layer rule engine (enthec/webappanalyzer community + custom overlay) and runtime readiness.
          </p>
        </div>

        <div className="flex gap-2">
        <button
          onClick={handleCleanup}
          disabled={cleaning}
          className="flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-semibold text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
        >
          {cleaning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
          <span>Run Retention Cleanup</span>
        </button>
        <button
          onClick={handleSync}
          disabled={syncing}
          className="flex items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
        >
          {syncing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
          <span>Sync Community Rules</span>
        </button>
        </div>
      </div>

      {message && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300">
          {message}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Health Cards */}
      {health && (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Server className="h-3.5 w-3.5 text-cyan-400" />
              <span>Runtime</span>
            </div>
            <div className="mt-2 font-mono text-sm font-semibold text-white">
              Python {health.python_version} ({health.architecture})
            </div>
            <div className="mt-1 text-[11px] text-slate-400">
              SQLite: <span className="text-emerald-300">{health.sqlite}</span> • Auth:{' '}
              {health.auth_enabled ? 'ON' : 'OFF'}
            </div>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="text-xs text-slate-400">Playwright Chromium</div>
            <div className="mt-2 flex items-center gap-1.5 text-sm font-semibold">
              {health.playwright.chromium_available ? (
                <>
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                  <span className="text-emerald-300">Ready</span>
                </>
              ) : (
                <>
                  <XCircle className="h-4 w-4 text-amber-400" />
                  <span className="text-amber-300">Unavailable</span>
                </>
              )}
            </div>
            <div className="mt-1 truncate text-[11px] text-slate-400">{health.playwright.detail}</div>
            {health.playwright.executable_path && (
              <div className="mt-0.5 truncate font-mono text-[10px] text-slate-500">
                {health.playwright.executable_path}
              </div>
            )}
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="text-xs text-slate-400">Camoufox / Anti-bot Bypass</div>
            <div className="mt-2 flex items-center gap-1.5 text-sm font-semibold">
              {health.camoufox.available ? (
                <>
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                  <span className="text-emerald-300">Available</span>
                </>
              ) : (
                <>
                  <XCircle className="h-4 w-4 text-amber-400" />
                  <span className="text-amber-300">
                    {health.camoufox.installed ? 'Binary missing' : 'Not installed'}
                  </span>
                </>
              )}
            </div>
            <div className="mt-1 text-[11px] text-slate-400">
              Stealth falls back to Playwright reduced-automation flags.
              {health.camoufox.architecture ? ` • arch ${health.camoufox.architecture}` : ''}
            </div>
            <div className="mt-0.5 line-clamp-2 text-[11px] text-slate-500">{health.camoufox.detail}</div>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="text-xs text-slate-400">Loaded Rules</div>
            <div className="mt-2 text-lg font-bold text-cyan-300">{health.rules.total_count}</div>
            <div className="text-[11px] text-slate-400">
              {health.rules.community_count} community • {health.rules.custom_count} custom •{' '}
              {health.rules.merged_count} merged
            </div>
            <div className="mt-0.5 text-[11px] text-slate-500">
              Concurrency: browsers {health.concurrency.max_browsers} • fast scans{' '}
              {health.concurrency.max_fast_scans} • retention {health.retention_days}d
              {catalog?.last_synced_at ? ` • last sync ${catalog.last_synced_at.slice(0, 10)}` : ''}
            </div>
          </div>
        </div>
      )}

      {/* Rule Explorer */}
      {catalog && (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white">
              Rule Catalog ({catalog.rules.length} shown of {catalog.total_count})
            </h3>
            <div className="flex flex-wrap gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search rules…"
                  className="rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <select
                value={source}
                onChange={(e) => setSource(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
              >
                <option value="">All sources</option>
                <option value="custom">custom</option>
                <option value="merged">merged</option>
                <option value="community">community</option>
              </select>
            </div>
          </div>

          <div className="mb-3 flex flex-wrap gap-1.5">
            {Object.entries(catalog.categories).map(([cat, count]) => (
              <span key={cat} className="rounded-lg bg-slate-950 px-2 py-1 text-[11px] text-slate-300">
                {cat}: <span className="font-mono text-cyan-300">{count}</span>
              </span>
            ))}
          </div>

          <div className="max-h-96 overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-slate-900 text-[11px] uppercase text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Name</th>
                  <th className="py-2 pr-3">Group</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2">Signals</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {catalog.rules.map((r) => (
                  <tr key={r.name}>
                    <td className="py-1.5 pr-3 font-medium text-slate-200">{r.name}</td>
                    <td className="py-1.5 pr-3 text-slate-400">{r.display_group}</td>
                    <td className="py-1.5 pr-3 font-mono text-[11px] text-cyan-300">{r.source}</td>
                    <td className="py-1.5 font-mono text-slate-400">{r.signals_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
