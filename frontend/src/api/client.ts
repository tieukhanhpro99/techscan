import type {
  CompareResponse,
  HealthResponse,
  RuleCatalogResponse,
  ScanAccepted,
  ScanHistoryResponse,
  ScanReport,
  ScanRequestPayload,
} from '../types'

const KEY_STORAGE = 'techscan_api_key'

export function getStoredApiKey(): string {
  try {
    return localStorage.getItem(KEY_STORAGE) || ''
  } catch {
    return ''
  }
}

export function setStoredApiKey(key: string): void {
  try {
    if (key.trim()) {
      localStorage.setItem(KEY_STORAGE, key.trim())
    } else {
      localStorage.removeItem(KEY_STORAGE)
    }
  } catch {
    // ignore storage quota errors
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const apiKey = getStoredApiKey()
  const headers = new Headers(init.headers)
  if (apiKey) {
    headers.set('X-API-Key', apiKey)
  }
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  const resp = await fetch(path, { ...init, headers })
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`
    try {
      const data = await resp.json()
      detail = data.detail ? (typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail)) : detail
    } catch {
      // ignore
    }
    throw new Error(detail)
  }
  if (resp.status === 204) {
    return undefined as T
  }
  return resp.json() as Promise<T>
}

export const api = {
  startScan(payload: ScanRequestPayload): Promise<ScanAccepted> {
    return request<ScanAccepted>('/api/v1/scans', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },

  getScan(jobId: string): Promise<ScanReport> {
    return request<ScanReport>(`/api/v1/scans/${encodeURIComponent(jobId)}`)
  },

  listScans(params: {
    domain?: string
    status?: string
    day?: string
    page?: number
    size?: number
  }): Promise<ScanHistoryResponse> {
    const qs = new URLSearchParams()
    if (params.domain) qs.set('domain', params.domain)
    if (params.status) qs.set('status', params.status)
    if (params.day) qs.set('day', params.day)
    qs.set('page', String(params.page ?? 1))
    qs.set('size', String(params.size ?? 20))
    return request<ScanHistoryResponse>(`/api/v1/scans?${qs.toString()}`)
  },

  compareScans(a: string, b: string): Promise<CompareResponse> {
    const qs = new URLSearchParams({ a, b })
    return request<CompareResponse>(`/api/v1/scans/compare?${qs.toString()}`)
  },

  deleteScan(jobId: string): Promise<void> {
    return request<void>(`/api/v1/scans/${encodeURIComponent(jobId)}`, { method: 'DELETE' })
  },

  getHealth(): Promise<HealthResponse> {
    return request<HealthResponse>('/api/v1/health')
  },

  getRules(search = '', source = ''): Promise<RuleCatalogResponse> {
    const qs = new URLSearchParams({ limit: '500' })
    if (search) qs.set('search', search)
    if (source) qs.set('source', source)
    return request<RuleCatalogResponse>(`/api/v1/rules?${qs.toString()}`)
  },

  syncRules(): Promise<{ synced: boolean; meta: Record<string, unknown>; rules: Record<string, number> }> {
    return request('/api/v1/rules/sync', { method: 'POST' })
  },

  addCustomRule(payload: {
    name: string
    category: string
    domain_pattern: string
    signal_types?: ('network' | 'scriptSrc' | 'iframe')[]
  }): Promise<{ saved: boolean; name: string; pattern: string; rules: Record<string, number> }> {
    return request('/api/v1/rules/custom', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },

  runCleanup(): Promise<{ deleted_scans: number; retention_days: number }> {
    return request('/api/v1/maintenance/cleanup', { method: 'POST' })
  },

  eventsUrl(jobId: string): string {
    const apiKey = getStoredApiKey()
    const base = `/api/v1/scans/${encodeURIComponent(jobId)}/events`
    return apiKey ? `${base}?api_key=${encodeURIComponent(apiKey)}` : base
  },

  async downloadExport(jobId: string): Promise<void> {
    const apiKey = getStoredApiKey()
    const headers = new Headers()
    if (apiKey) headers.set('X-API-Key', apiKey)
    const resp = await fetch(`/api/v1/scans/${encodeURIComponent(jobId)}/export?format=json`, {
      headers,
    })
    if (!resp.ok) {
      throw new Error(`Export failed (HTTP ${resp.status})`)
    }
    const blob = await resp.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `techscan-${jobId}.json`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  },

  screenshotUrl(jobId: string, filename: string): string {
    const apiKey = getStoredApiKey()
    const base = `/api/v1/scans/${encodeURIComponent(jobId)}/screenshots/${encodeURIComponent(filename)}`
    return apiKey ? `${base}?api_key=${encodeURIComponent(apiKey)}` : base
  },
}
