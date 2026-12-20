import { useState } from 'react'
import { ChevronDown, ChevronRight, RefreshCw } from 'lucide-react'

export default function FirewallPanel({
  firewallState = { table: 'inet hmg_guard', set: 'quarantined_ips', raw: '', elements: [], count: 0 },
  loading = false,
  busyAction = null,
  onRefresh,
  onReleaseIp,
}) {
  const [showRaw, setShowRaw] = useState(false)
  const elements = firewallState?.elements || firewallState?.rules || []
  const rawOutput = firewallState?.raw || ''

  return (
    <section className="bg-[#101217] border border-[#222631] rounded-lg overflow-hidden flex flex-col">
      <div className="px-4 py-2.5 border-b border-[#222631] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h3 className="text-xs font-medium uppercase tracking-wider text-[#8b93a7]">
            Kernel nftables Set
          </h3>
          <span className="font-mono-tech text-[11px] text-[#565e70]">
            {firewallState?.table || 'inet hmg_guard'} ·{' '}
            {firewallState?.set || 'quarantined_ips'}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <span className="font-mono-tech text-xs text-[#edf0f5] bg-[#090a0d] border border-[#222631] rounded px-1.5 py-0.5">
            {elements.length}
          </span>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            title="Refresh live nft list table output"
            className="p-1 rounded border border-[#222631] bg-[#090a0d] text-[#8b93a7] hover:text-[#edf0f5] hover:bg-[#171a21] transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {elements.length === 0 ? (
        <div className="p-4 text-xs text-[#565e70]">
          No active IPs in{' '}
          <span className="font-mono-tech text-[#8b93a7]">
            {firewallState?.set || 'quarantined_ips'}
          </span>
          .
        </div>
      ) : (
        <div className="divide-y divide-[#222631] max-h-64 overflow-y-auto">
          {elements.map((entry) => {
            const releasing = entry.ip && busyAction === `release:${entry.ip}`
            return (
              <div
                key={`${entry.ip}-${entry.raw || ''}`}
                className="px-4 py-3 flex items-center justify-between gap-3 hover:bg-[#171a21] transition-colors"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono-tech text-xs font-medium text-[#edf0f5]">
                      {entry.ip}
                    </span>
                    <span className="font-mono-tech text-[10px] text-[#ef4444] bg-[rgba(239,68,68,0.10)] border border-[rgba(239,68,68,0.28)] rounded px-1.5 py-0.5">
                      DROP
                    </span>
                    {entry.timeout && (
                      <span className="font-mono-tech text-[11px] text-[#8b93a7]">
                        timeout {entry.timeout}
                      </span>
                    )}
                    {entry.expires && (
                      <span className="font-mono-tech text-[11px] text-[#f59e0b]">
                        expires {entry.expires}
                      </span>
                    )}
                  </div>
                </div>

                {entry.ip && (
                  <button
                    type="button"
                    disabled={Boolean(releasing)}
                    onClick={() => onReleaseIp(entry.ip)}
                    className="shrink-0 px-2.5 py-1 text-xs font-medium rounded border border-[#222631] bg-[#090a0d] text-[#edf0f5] hover:bg-[#171a21] transition-colors disabled:opacity-50"
                  >
                    {releasing ? 'Releasing...' : 'Release'}
                  </button>
                )}
              </div>
            )
          })}
        </div>
      )}

      {/* Collapsible raw nft list table output */}
      <div className="border-t border-[#222631] bg-[#090a0d]">
        <button
          type="button"
          onClick={() => setShowRaw((prev) => !prev)}
          className="w-full px-4 py-2 flex items-center gap-1.5 text-[11px] font-mono-tech text-[#8b93a7] hover:text-[#edf0f5] transition-colors"
        >
          {showRaw ? (
            <ChevronDown className="w-3.5 h-3.5" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5" />
          )}
          <span>nft list table inet hmg_guard</span>
        </button>

        {showRaw && (
          <pre className="px-4 pb-3 pt-1 font-mono-tech text-[11px] text-[#8b93a7] overflow-x-auto leading-relaxed">
            {rawOutput || '(no table output)'}
          </pre>
        )}
      </div>
    </section>
  )
}
