import { ArrowRight, Minus, Plus, RefreshCw, X } from 'lucide-react'
import type { CompareResponse } from '../types'

interface CompareModalProps {
  data: CompareResponse
  onClose: () => void
}

export function CompareModal({ data, onClose }: CompareModalProps) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-bold text-white">Compare Scans Diff</h3>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 grid items-center gap-3 sm:grid-cols-[1fr_auto_1fr]">
          <div className="rounded-xl border border-slate-800 bg-slate-950 p-3 text-xs">
            <div className="font-mono text-[10px] uppercase text-slate-500">Scan A (Baseline)</div>
            <div className="mt-1 font-semibold text-white">{data.scan_a.domain}</div>
            <div className="text-slate-400">{new Date(data.scan_a.created_at).toLocaleString()}</div>
            <div className="mt-1 font-mono text-cyan-300">
              {data.scan_a.technology_count} techs • Sec {data.scan_a.security_score} • {data.scan_a.scan_status}
            </div>
            <div className="truncate text-slate-500">{data.scan_a.url}</div>
          </div>
          <ArrowRight className="mx-auto h-4 w-4 text-slate-500" />
          <div className="rounded-xl border border-slate-800 bg-slate-950 p-3 text-xs">
            <div className="font-mono text-[10px] uppercase text-slate-500">Scan B (Target)</div>
            <div className="mt-1 font-semibold text-white">{data.scan_b.domain}</div>
            <div className="text-slate-400">{new Date(data.scan_b.created_at).toLocaleString()}</div>
            <div className="mt-1 font-mono text-cyan-300">
              {data.scan_b.technology_count} techs • Sec {data.scan_b.security_score}
              {data.security_score_diff !== 0 && (
                <span className={data.security_score_diff > 0 ? ' text-emerald-400' : ' text-rose-400'}>
                  {' '}({data.security_score_diff > 0 ? '+' : ''}{data.security_score_diff})
                </span>
              )}
            </div>
          </div>
        </div>

        <div className="mt-5 grid gap-4 md:grid-cols-2">
          <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-3">
            <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
              <Plus className="h-3.5 w-3.5" />
              <span>Added ({data.added.length})</span>
            </div>
            {data.added.length === 0 ? (
              <p className="text-xs text-slate-500">No new technologies.</p>
            ) : (
              <ul className="space-y-1 text-xs text-emerald-200">
                {data.added.map((t) => (
                  <li key={t.name} className="font-mono">
                    + {t.name} {t.version ? `v${t.version}` : ''}
                    {t.display_group ? <span className="text-emerald-500"> • {t.display_group}</span> : ''}
                    {t.confidence != null ? <span className="text-emerald-500"> • {t.confidence}%</span> : ''}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="rounded-xl border border-rose-500/20 bg-rose-500/5 p-3">
            <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-rose-300">
              <Minus className="h-3.5 w-3.5" />
              <span>Removed ({data.removed.length})</span>
            </div>
            {data.removed.length === 0 ? (
              <p className="text-xs text-slate-500">No removed technologies.</p>
            ) : (
              <ul className="space-y-1 text-xs text-rose-200">
                {data.removed.map((t) => (
                  <li key={t.name} className="font-mono">
                    - {t.name} {t.version ? `v${t.version}` : ''}
                    {t.display_group ? <span className="text-rose-500"> • {t.display_group}</span> : ''}
                    {t.confidence != null ? <span className="text-rose-500"> • {t.confidence}%</span> : ''}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        <div className="mt-4 rounded-xl border border-amber-500/20 bg-amber-500/5 p-3">
          <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-amber-300">
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Version Changed ({data.version_changed.length})</span>
          </div>
          {data.version_changed.length === 0 ? (
            <p className="text-xs text-slate-500">No version changes.</p>
          ) : (
            <ul className="space-y-1 text-xs text-amber-200">
              {data.version_changed.map((t) => (
                <li key={t.name} className="font-mono">
                  {t.name}: {t.from_version || 'unknown'} → {t.to_version || 'unknown'}
                </li>
              ))}
            </ul>
          )}
        </div>

        {(data.challenge_diff.added.length > 0 || data.challenge_diff.removed.length > 0) && (
          <div className="mt-4 rounded-xl border border-orange-500/20 bg-orange-500/5 p-3">
            <div className="mb-2 text-xs font-semibold text-orange-300">Challenge Diff</div>
            {data.challenge_diff.added.length > 0 && (
              <p className="font-mono text-xs text-orange-200">Added: {data.challenge_diff.added.join(', ')}</p>
            )}
            {data.challenge_diff.removed.length > 0 && (
              <p className="font-mono text-xs text-orange-200">Removed: {data.challenge_diff.removed.join(', ')}</p>
            )}
          </div>
        )}

        <div className="mt-4 text-right text-xs text-slate-400">
          Unchanged technologies: <span className="font-mono text-slate-200">{data.unchanged_count}</span>
        </div>
      </div>
    </div>
  )
}
