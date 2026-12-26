import { useState } from 'react'
import { History, KeyRound, Radar, ShieldCheck, X } from 'lucide-react'
import { getStoredApiKey, setStoredApiKey } from '../api/client'

export type PageView = 'scan' | 'history' | 'rules'

interface NavbarProps {
  active: PageView
  onNavigate: (page: PageView) => void
  onApiKeySaved?: () => void
}

export function Navbar({ active, onNavigate, onApiKeySaved }: NavbarProps) {
  const [showKeyModal, setShowKeyModal] = useState(false)
  const [apiKeyInput, setApiKeyInput] = useState(() => getStoredApiKey())

  const navItems: { id: PageView; label: string; icon: typeof Radar }[] = [
    { id: 'scan', label: 'New Scan', icon: Radar },
    { id: 'history', label: 'History', icon: History },
    { id: 'rules', label: 'Rules & System', icon: ShieldCheck },
  ]

  const saveKey = () => {
    setStoredApiKey(apiKeyInput)
    setShowKeyModal(false)
    onApiKeySaved?.()
  }

  return (
    <>
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/80 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3 sm:px-6">
          <button
            onClick={() => onNavigate('scan')}
            className="flex items-center gap-2.5 text-left"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-indigo-600 shadow-lg shadow-cyan-500/20">
              <Radar className="h-5 w-5 text-white" />
            </div>
            <div>
              <div className="text-sm font-semibold tracking-tight text-white">TechScan</div>
              <div className="text-[11px] text-slate-400">Deep Tech Stack Scanner</div>
            </div>
          </button>

          <nav className="flex items-center gap-1 rounded-xl border border-slate-800 bg-slate-900/70 p-1">
            {navItems.map((item) => {
              const Icon = item.icon
              const isActive = active === item.id
              return (
                <button
                  key={item.id}
                  onClick={() => onNavigate(item.id)}
                  className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    isActive
                      ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/30'
                      : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">{item.label}</span>
                </button>
              )
            })}
          </nav>

          <button
            onClick={() => {
              setApiKeyInput(getStoredApiKey())
              setShowKeyModal(true)
            }}
            className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900/70 px-2.5 py-1.5 text-xs text-slate-300 transition hover:border-slate-700 hover:text-white"
            title="Configure X-API-Key"
          >
            <KeyRound className="h-3.5 w-3.5 text-cyan-400" />
            <span className="hidden md:inline">
              {getStoredApiKey() ? 'Key Set' : 'API Key'}
            </span>
          </button>
        </div>
      </header>

      {showKeyModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-5 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">X-API-Key Authentication</h3>
              <button
                onClick={() => setShowKeyModal(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mt-2 text-xs text-slate-400">
              If <code className="text-cyan-300">APP_ACCESS_TOKEN</code> is configured in your backend{' '}
              <code className="text-cyan-300">.env</code>, enter it here. Stored locally in your browser.
            </p>
            <input
              type="password"
              value={apiKeyInput}
              onChange={(e) => setApiKeyInput(e.target.value)}
              placeholder="Leave empty if auth is disabled"
              className="mt-3 w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
            <div className="mt-4 flex justify-end gap-2">
              <button
                onClick={() => {
                  setApiKeyInput('')
                  setStoredApiKey('')
                  setShowKeyModal(false)
                  onApiKeySaved?.()
                }}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
              >
                Clear
              </button>
              <button
                onClick={saveKey}
                className="rounded-lg bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
              >
                Save Key
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  )
}
