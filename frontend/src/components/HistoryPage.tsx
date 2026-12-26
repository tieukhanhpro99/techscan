import { useCallback, useEffect, useRef, useState } from 'react'
import { GitCompare, Loader2, Search, Trash2 } from 'lucide-react'
import { api } from '../api/client'
import type { CompareResponse, ScanHistoryItem } from '../types'
import { formatDateTime, formatDuration } from '../utils/sanitize'
import { CompareModal } from './CompareModal'

interface HistoryPageProps {
  onOpenReport: (jobId: string) => void
  refreshKey?: number
}

export function HistoryPage({ onOpenReport, refreshKey }: HistoryPageProps) {
  const [items, setItems] = useState<ScanHistoryItem[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [domain, setDomain] = useState('')
  const [status, setStatus] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [selected, setSelected] = useState<string[]>([])
  const [compareData, setCompareData] = useState<CompareResponse | null>(null)
  const [comparing, setComparing] = useState(false)
  const [debouncedDomain, setDebouncedDomain] = useState('')
  const reqSeq = useRef(0)

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedDomain(domain.trim()), 300)
    return () => window.clearTimeout(t)
  }, [domain])

  const load = useCallback(async () => {
    const seq = ++reqSeq.current
    setLoading(true)
    setError(null)
    try {
      const resp = await api.listScans({ domain: debouncedDomain, status, page, size: 15 })
      if (seq !== reqSeq.current) return // stale response
      setItems(resp.items)
      setTotal(resp.total)
    } catch (err) {
      if (seq !== reqSeq.current) return
      setError(err instanceof Error ? err.message : 'Failed to load history')
    } finally {
      if (seq === reqSeq.current) setLoading(false)
    }
  }, [debouncedDomain, status, page])

  useEffect(() => {
    load()
  }, [load, refreshKey])

  // A compare selection must refer to visible rows.
  useEffect(() => {
    setSelected((prev) => prev.filter((id) => items.some((it) => it.id === id)))
  }, [items])

  const toggleSelect = (id: string) => {
    setSelected((prev) => {
      if (prev.includes(id)) return prev.filter((x) => x !== id)
      if (prev.length >= 2) return [prev[1], id]
      return [...prev, id]
    })
  }

  const handleCompare = async () => {
    if (selected.length !== 2) return
    setComparing(true)
    setError(null)
    try {
      const data = await api.compareScans(selected[0], selected[1])
      setCompareData(data)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Compare failed')
    } finally {
      setComparing(false)
    }
  }

  const handleDelete = async (id: string) => {
    if (!window.confirm('Delete this scan record (and its screenshots)?')) return
    try {
      await api.deleteScan(id)
      setSelected((prev) => prev.filter((x) => x !== id))
      load()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed')
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white">Scan History</h2>
          <p className="text-xs text-slate-400">
            Select any two scans to compare tech stack changes over time.
          </p>
        </div>

        <button
          onClick={handleCompare}
          disabled={selected.length !== 2 || comparing}
          className="flex items-center gap-1.5 rounded-xl bg-indigo-500 px-4 py-2 text-xs font-semibold text-white transition hover:bg-indigo-400 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {comparing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <GitCompare className="h-3.5 w-3.5" />}
          <span>Compare Selected ({selected.length}/2)</span>
        </button>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap gap-2 rounded-xl border border-slate-800 bg-slate-900/70 p-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={domain}
            onChange={(e) => {
              setPage(1)
              setDomain(e.target.value)
            }}
            placeholder="Filter by domain…"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <select
          value={status}
          onChange={(e) => {
            setPage(1)
            setStatus(e.target.value)
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
        >
          <option value="">All statuses</option>
          <option value="queued">queued</option>
          <option value="running">running</option>
          <option value="completed">completed</option>
          <option value="partial">partial</option>
          <option value="challenged">challenged</option>
          <option value="blocked">blocked</option>
          <option value="failed">failed</option>
        </select>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      <div className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/70">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
              <tr>
                <th className="w-10 px-4 py-3">Diff</th>
                <th className="px-4 py-3">Domain</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Depth</th>
                <th className="px-4 py-3">Techs</th>
                <th className="px-4 py-3">Duration</th>
                <th className="px-4 py-3">Date</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {loading && items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-400">
                    Loading scan history…
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-400">
                    No scans found.
                  </td>
                </tr>
              ) : (
                items.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3">
                      <input
                        type="checkbox"
                        checked={selected.includes(item.id)}
                        onChange={() => toggleSelect(item.id)}
                        className="h-4 w-4 rounded accent-indigo-500"
                      />
                    </td>
                    <td className="px-4 py-3">
                      <button
                        onClick={() => onOpenReport(item.id)}
                        className="font-semibold text-cyan-300 hover:underline"
                      >
                        {item.domain}
                      </button>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-300">{item.status}</td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-400">{item.depth}</td>
                    <td className="px-4 py-3 font-mono text-slate-200">{item.technology_count}</td>
                    <td className="px-4 py-3 font-mono text-slate-400">{formatDuration(item.duration_ms)}</td>
                    <td className="px-4 py-3 text-slate-400">{formatDateTime(item.created_at)}</td>
                    <td className="px-4 py-3 text-right">
                      <button
                        onClick={() => handleDelete(item.id)}
                        className="rounded-lg p-1.5 text-slate-500 hover:bg-rose-500/10 hover:text-rose-400"
                        title="Delete scan"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="flex items-center justify-between border-t border-slate-800 px-4 py-2.5 text-xs text-slate-400">
          <span>Total: {total}</span>
          <div className="flex gap-2">
            <button
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="rounded-lg border border-slate-700 px-2.5 py-1 hover:bg-slate-800 disabled:opacity-40"
            >
              Prev
            </button>
            <span className="py-1 font-mono">Page {page}</span>
            <button
              disabled={page * 15 >= total}
              onClick={() => setPage((p) => p + 1)}
              className="rounded-lg border border-slate-700 px-2.5 py-1 hover:bg-slate-800 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      </div>

      {compareData && <CompareModal data={compareData} onClose={() => setCompareData(null)} />}
    </div>
  )
}
