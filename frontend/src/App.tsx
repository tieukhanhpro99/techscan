import { Component, useEffect, useRef, useState, type ReactNode } from 'react'
import { api } from './api/client'
import { HistoryPage } from './components/HistoryPage'
import { LiveProgress } from './components/LiveProgress'
import { Navbar, type PageView } from './components/Navbar'
import { RulesSystemPage } from './components/RulesSystemPage'
import { ScanForm } from './components/ScanForm'
import { ScanResult } from './components/ScanResult'
import type { SSEEvent, ScanReport, ScanRequestPayload } from './types'

const ACTIVE_JOB_KEY = 'techscan_active_job'
const TERMINAL = ['completed', 'partial', 'challenged', 'blocked', 'failed']

class ReportErrorBoundary extends Component<{ children: ReactNode }, { error: string | null }> {
  state = { error: null as string | null }
  static getDerivedStateFromError(err: Error) {
    return { error: err.message }
  }
  render() {
    if (this.state.error) {
      return (
        <div className="rounded-2xl border border-rose-500/30 bg-rose-500/10 p-5 text-sm text-rose-200">
          Could not render this report ({this.state.error}). The scan data is still available via
          Export JSON on the History page.
        </div>
      )
    }
    return this.props.children
  }
}

function loadActiveJob(): { id: string; url: string } | null {
  try {
    const raw = sessionStorage.getItem(ACTIVE_JOB_KEY)
    return raw ? (JSON.parse(raw) as { id: string; url: string }) : null
  } catch {
    return null
  }
}

export function App() {
  const [page, setPage] = useState<PageView>('scan')
  const [starting, setStarting] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)
  const [activeJob, setActiveJob] = useState<{ id: string; url: string } | null>(null)
  const [progress, setProgress] = useState(0)
  const [activeTier, setActiveTier] = useState<number | null>(null)
  const [events, setEvents] = useState<SSEEvent[]>([])
  const [report, setReport] = useState<ScanReport | null>(null)
  const [refreshKey, setRefreshKey] = useState(0)
  const eventSourceRef = useRef<EventSource | null>(null)
  const pollRef = useRef<number | null>(null)
  const progressRef = useRef(0)
  const tierRef = useRef<number | null>(null)

  useEffect(() => {
    progressRef.current = progress
  }, [progress])

  useEffect(() => {
    tierRef.current = activeTier
  }, [activeTier])

  const stopWatchers = () => {
    if (eventSourceRef.current) {
      eventSourceRef.current.close()
      eventSourceRef.current = null
    }
    if (pollRef.current !== null) {
      window.clearInterval(pollRef.current)
      pollRef.current = null
    }
  }

  useEffect(() => () => stopWatchers(), [])

  const finishWithReport = async (jobId: string) => {
    stopWatchers()
    try {
      sessionStorage.removeItem(ACTIVE_JOB_KEY)
    } catch { /* ignore */ }
    try {
      const full = await api.getScan(jobId)
      setReport(full)
      setActiveJob(null)
      setRefreshKey((k) => k + 1)
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to load scan report')
      setActiveJob(null)
    }
  }

  /** Poll GET /scans/{id} as a fallback when the SSE stream drops. */
  const startPolling = (jobId: string) => {
    if (pollRef.current !== null) return
    pollRef.current = window.setInterval(async () => {
      try {
        const cur = await api.getScan(jobId)
        if (TERMINAL.includes(cur.scan_status) && cur.completed_at) {
          await finishWithReport(jobId)
        }
      } catch {
        /* keep polling; transient network errors are expected */
      }
    }, 3000)
  }

  const attachToJob = (jobId: string) => {
    stopWatchers()
    const es = new EventSource(api.eventsUrl(jobId))
    eventSourceRef.current = es

    const handleEvent = (raw: MessageEvent) => {
      try {
        const parsed = JSON.parse(raw.data) as SSEEvent
        setEvents((prev) => [...prev.slice(-300), parsed])
        if (typeof parsed.progress === 'number') setProgress(parsed.progress)
        if (typeof parsed.tier === 'number') setActiveTier(parsed.tier)
      } catch {
        // ignore malformed keepalive
      }
    }

    es.addEventListener('progress', handleEvent)
    es.addEventListener('done', async (raw: MessageEvent) => {
      handleEvent(raw)
      await finishWithReport(jobId)
    })
    es.addEventListener('error', async (raw: MessageEvent) => {
      if (raw?.data) {
        handleEvent(raw)
        await finishWithReport(jobId)
      } else {
        // Close EventSource before polling so auto-reconnect and polling do not overlap.
        es.close()
        if (eventSourceRef.current === es) {
          eventSourceRef.current = null
        }
        setEvents((prev) => [
          ...prev.slice(-300),
          {
            event: 'progress',
            message: 'Live stream interrupted — polling for scan completion…',
            progress: progressRef.current,
            tier: tierRef.current,
            timestamp: new Date().toISOString(),
          } as SSEEvent,
        ])
        startPolling(jobId)
      }
    })
  }

  // Resume an in-flight scan after a page refresh.
  useEffect(() => {
    const saved = loadActiveJob()
    if (!saved) return
    let cancelled = false
    ;(async () => {
      try {
        const cur = await api.getScan(saved.id)
        if (cancelled) return
        if (TERMINAL.includes(cur.scan_status) && cur.completed_at) {
          try { sessionStorage.removeItem(ACTIVE_JOB_KEY) } catch { /* ignore */ }
          return
        }
        setActiveJob(saved)
        setProgress(5)
        attachToJob(saved.id)
      } catch {
        try { sessionStorage.removeItem(ACTIVE_JOB_KEY) } catch { /* ignore */ }
      }
    })()
    return () => { cancelled = true }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const startScan = async (payload: ScanRequestPayload) => {
    stopWatchers()
    setFormError(null)
    setReport(null)
    setEvents([])
    setProgress(2)
    setActiveTier(0)
    setStarting(true)
    try {
      const accepted = await api.startScan(payload)
      setActiveJob({ id: accepted.id, url: accepted.url })
      try {
        sessionStorage.setItem(ACTIVE_JOB_KEY, JSON.stringify({ id: accepted.id, url: accepted.url }))
      } catch { /* ignore */ }
      attachToJob(accepted.id)
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Could not start scan')
    } finally {
      setStarting(false)
    }
  }

  const openReportById = async (jobId: string) => {
    stopWatchers()
    setFormError(null)
    try {
      const full = await api.getScan(jobId)
      if ((full.scan_status === 'queued' || full.scan_status === 'running') && !full.completed_at) {
        // Still running: show live progress instead of the in-progress skeleton.
        setReport(null)
        setActiveJob({ id: jobId, url: full.url })
        setEvents([])
        setProgress(5)
        try {
          sessionStorage.setItem(ACTIVE_JOB_KEY, JSON.stringify({ id: jobId, url: full.url }))
        } catch { /* ignore */ }
        setPage('scan')
        attachToJob(jobId)
        return
      }
      setActiveJob(null)
      setReport(full)
      setPage('scan')
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Could not load report')
    }
  }

  return (
    <div className="min-h-screen text-slate-100">
      <Navbar
        active={page}
        onNavigate={(next) => {
          setPage(next)
          if (next === 'scan' && !activeJob && !report) {
            setFormError(null)
          }
        }}
        onApiKeySaved={() => setRefreshKey((k) => k + 1)}
      />

      <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
        {page === 'scan' && (
          <>
            {report ? (
              <ReportErrorBoundary>
                <ScanResult
                  report={report}
                  onBack={() => {
                    setReport(null)
                    setPage('history')
                  }}
                />
              </ReportErrorBoundary>
            ) : activeJob ? (
              <LiveProgress
                url={activeJob.url}
                progress={progress}
                events={events}
                activeTier={activeTier}
              />
            ) : (
              <ScanForm loading={starting} error={formError} onSubmit={startScan} />
            )}
          </>
        )}

        {page === 'history' && (
          <HistoryPage onOpenReport={openReportById} refreshKey={refreshKey} />
        )}

        {page === 'rules' && <RulesSystemPage refreshKey={refreshKey} />}
      </main>
    </div>
  )
}

export default App
