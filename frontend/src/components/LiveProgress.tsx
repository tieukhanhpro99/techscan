import { useEffect, useRef } from 'react'
import { CheckCircle2, Loader2, Terminal } from 'lucide-react'
import type { SSEEvent } from '../types'

interface LiveProgressProps {
  url: string
  progress: number
  events: SSEEvent[]
  activeTier: number | null
}

const TIERS = [
  { id: 1, name: 'DNS & TLS' },
  { id: 2, name: 'HTTP & Probes' },
  { id: 3, name: 'Browser DOM' },
  { id: 4, name: 'Crawl & Cart' },
  { id: 5, name: 'Rule Engine' },
]

export function LiveProgress({ url, progress, events, activeTier }: LiveProgressProps) {
  const logRef = useRef<HTMLDivElement | null>(null)
  useEffect(() => {
    const el = logRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [events.length])
  const finished = progress >= 100 || events.some((e) => e.event === 'done' || e.event === 'error')
  return (
    <div className="mx-auto max-w-4xl rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-2xl">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
          <div>
            <h2 className="text-sm font-semibold text-white">Scanning Target…</h2>
            <p className="font-mono text-xs text-slate-400">{url}</p>
          </div>
        </div>
        <span className="rounded-lg bg-cyan-500/15 px-2.5 py-1 font-mono text-xs font-semibold text-cyan-300">
          {Math.min(100, Math.max(0, progress))}%
        </span>
      </div>

      {/* Progress Bar */}
      <div className="mt-4 h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
        <div
          className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-indigo-500 transition-all duration-300"
          style={{ width: `${Math.min(100, Math.max(2, progress))}%` }}
        />
      </div>

      {/* Tier Badges */}
      <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-5">
        {TIERS.map((tier) => {
          const done = finished || (activeTier !== null && activeTier > tier.id)
          const current = !finished && activeTier === tier.id
          return (
            <div
              key={tier.id}
              className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-medium ${
                done
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                  : current
                  ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                  : 'border-slate-800 bg-slate-950/60 text-slate-500'
              }`}
            >
              {done ? (
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
              ) : (
                <span className="font-mono text-[10px]">T{tier.id}</span>
              )}
              <span className="truncate">{tier.name}</span>
            </div>
          )
        })}
      </div>

      {/* Event Stream Console */}
      <div className="mt-5 rounded-xl border border-slate-800 bg-slate-950 p-3">
        <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
          <Terminal className="h-3.5 w-3.5 text-cyan-400" />
          <span>Live SSE Stream</span>
        </div>
        <div ref={logRef} className="max-h-64 space-y-1 overflow-y-auto font-mono text-xs">
          {events.map((ev, idx) => (
            <div key={idx} className="flex gap-2.5 py-0.5">
              <span className="shrink-0 text-slate-500">
                {new Date(ev.timestamp).toLocaleTimeString()}
              </span>
              <span
                className={
                  ev.event === 'error'
                    ? 'text-rose-400'
                    : ev.event === 'done'
                    ? 'text-emerald-400'
                    : 'text-slate-200'
                }
              >
                {ev.message}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
