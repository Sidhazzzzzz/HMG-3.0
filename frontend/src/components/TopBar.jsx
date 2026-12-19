export default function TopBar({
  activeView,
  onViewChange,
  wsStatus,
  autoBlockEnabled,
  togglingAutoBlock,
  onToggleAutoBlock,
}) {
  const isLive = wsStatus === 'live'

  return (
    <header className="h-14 w-full shrink-0 bg-[#101217] border-b border-[#222631] px-4 sm:px-6 flex items-center justify-between gap-4">
      {/* Left: Wordmark + Version + WS Indicator */}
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
              ? 'Connected to gateway event stream'
              : 'Attempting to reconnect to gateway WebSocket'
          }
        >
          <span
            className={`w-1.5 h-1.5 rounded-full ${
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

      {/* Center: Segmented View Switcher */}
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

      {/* Right: Hardware-style Auto-Block Toggle */}
      <div className="flex items-center gap-2.5">
        <span className="text-xs text-[#8b93a7] hidden md:inline">
          Auto-Block High Risk
        </span>
        <button
          type="button"
          role="switch"
          aria-checked={autoBlockEnabled}
          aria-label="Auto-Block High Risk"
          disabled={togglingAutoBlock}
          onClick={() => onToggleAutoBlock(!autoBlockEnabled)}
          className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-sm border transition-colors focus:outline-none ${
            autoBlockEnabled
              ? 'bg-[rgba(34,197,94,0.16)] border-[rgba(34,197,94,0.45)]'
              : 'bg-[#090a0d] border-[#222631]'
          } ${togglingAutoBlock ? 'opacity-60' : ''}`}
        >
          <span
            className={`inline-block h-3.5 w-3.5 rounded-[2px] transition-transform ${
              autoBlockEnabled
                ? 'translate-x-[18px] bg-[#22c55e]'
                : 'translate-x-[2px] bg-[#565e70]'
            }`}
          />
        </button>
        <span
          className={`font-mono-tech text-[11px] w-7 ${
            autoBlockEnabled ? 'text-[#22c55e]' : 'text-[#565e70]'
          }`}
        >
          {autoBlockEnabled ? 'ON' : 'OFF'}
        </span>
      </div>
    </header>
  )
}
