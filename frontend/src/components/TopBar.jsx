import { LogOut } from 'lucide-react'

export default function TopBar({
  session,
  activeView,
  onViewChange,
  wsStatus,
  onSignOut,
}) {
  const isLive = wsStatus === 'live'
  const isAnalyst = session?.role === 'analyst'

  return (
    <header className="h-14 w-full shrink-0 bg-[#101217] border-b border-[#222631] px-4 sm:px-6 flex items-center justify-between gap-4">
      {/* Left: Wordmark + Version + Live WS indicator */}
      <div className="flex items-center gap-3 min-w-0">
        <div className="flex items-center gap-2">
          <span className="text-[15px] font-semibold tracking-tight text-[#edf0f5]">
            HMG
          </span>
          <span className="font-mono-tech text-[11px] font-medium text-[#8b93a7] bg-[#090a0d] border border-[#222631] rounded px-1.5 py-0.5 leading-none">
            v3.0
          </span>
        </div>

        <span className="h-4 w-px bg-[#222631] hidden sm:block" aria-hidden="true" />

        <div
          className="flex items-center gap-1.5 text-xs"
          title={
            isLive
              ? 'Connected to authenticated gateway WebSocket'
              : 'Reconnecting to gateway WebSocket'
          }
        >
          <span
            className={`w-1.5 h-1.5 rounded-full transition-colors ${
              isLive ? 'bg-[#22c55e]' : 'bg-[#f59e0b]'
            }`}
          />
          <span
            className={`font-mono-tech text-[11px] ${
              isLive ? 'text-[#22c55e]' : 'text-[#f59e0b]'
            }`}
          >
            {isLive ? 'Live' : 'Reconnecting'}
          </span>
        </div>
      </div>

      {/* Center: Segmented View Switcher (analyst only) */}
      {isAnalyst ? (
        <nav
          aria-label="Workspace View"
          className="flex items-center bg-[#090a0d] border border-[#222631] rounded-md p-0.5"
        >
          <button
            type="button"
            onClick={() => onViewChange('owner')}
            className={`px-3 py-1 text-xs font-medium rounded transition-colors ${
              activeView === 'owner'
                ? 'bg-[#171a21] text-[#edf0f5] border border-[#222631]'
                : 'text-[#8b93a7] hover:text-[#edf0f5] border border-transparent'
            }`}
          >
            Owner View
          </button>
          <button
            type="button"
            onClick={() => onViewChange('detective')}
            className={`px-3 py-1 text-xs font-medium rounded transition-colors ${
              activeView === 'detective'
                ? 'bg-[#171a21] text-[#edf0f5] border border-[#222631]'
                : 'text-[#8b93a7] hover:text-[#edf0f5] border border-transparent'
            }`}
          >
            Detective View
          </button>
        </nav>
      ) : (
        <div className="hidden sm:flex items-center font-mono-tech text-[11px] text-[#8b93a7] bg-[#090a0d] border border-[#222631] rounded px-2 py-1">
          Clinic Owner Portal
        </div>
      )}

      {/* Right: Actor + Sign Out */}
      <div className="flex items-center gap-2.5">
        <span className="hidden md:inline font-mono-tech text-[11px] text-[#8b93a7] bg-[#090a0d] border border-[#222631] rounded px-2 py-1">
          {session?.actor || 'user'}
        </span>
        <button
          type="button"
          onClick={onSignOut}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded border border-[#222631] bg-[#090a0d] text-[#8b93a7] hover:text-[#edf0f5] hover:bg-[#171a21] transition-colors"
        >
          <LogOut className="w-3.5 h-3.5" strokeWidth={1.75} />
          <span className="hidden sm:inline">Sign Out</span>
        </button>
      </div>
    </header>
  )
}
