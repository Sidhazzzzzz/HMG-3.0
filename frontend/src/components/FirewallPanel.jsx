import { RefreshCw } from 'lucide-react'

export default function FirewallPanel({
  rules = [],
  loading = false,
  busyAction = null,
  onRefresh,
  onReleaseIp,
}) {
  return (
    <section className="bg-[#101217] border border-[#222631] rounded-lg overflow-hidden flex flex-col">
      <div className="px-4 py-2.5 border-b border-[#222631] flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h3 className="text-xs font-medium uppercase tracking-wider text-[#8b93a7]">
            Firewall Rules
          </h3>
          <span className="font-mono-tech text-[11px] text-[#565e70]">
            inet hmg_guard forward
          </span>
        </div>

        <div className="flex items-center gap-2">
          <span className="font-mono-tech text-xs text-[#edf0f5] bg-[#090a0d] border border-[#222631] rounded px-1.5 py-0.5">
            {rules.length}
          </span>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            title="Refresh live nftables rules"
            className="p-1 rounded border border-[#222631] bg-[#090a0d] text-[#8b93a7] hover:text-[#edf0f5] hover:bg-[#171a21] transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {rules.length === 0 ? (
        <div className="p-4 text-xs text-[#565e70]">
          No active quarantine drop rules in{' '}
          <span className="font-mono-tech text-[#8b93a7]">inet hmg_guard forward</span>.
        </div>
      ) : (
        <div className="divide-y divide-[#222631] max-h-80 overflow-y-auto">
          {rules.map((rule) => {
            const releasing = rule.ip && busyAction === `release:${rule.ip}`
            return (
              <div
                key={`${rule.handle}-${rule.raw}`}
                className="px-4 py-3 flex items-start justify-between gap-3 hover:bg-[#171a21] transition-colors"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono-tech text-[11px] text-[#ef4444] bg-[rgba(239,68,68,0.10)] border border-[rgba(239,68,68,0.28)] rounded px-1.5 py-0.5">
                      handle #{rule.handle}
                    </span>
                    {rule.ip && (
                      <span className="font-mono-tech text-xs font-medium text-[#edf0f5]">
                        {rule.ip}
                      </span>
                    )}
                    {rule.comment && (
                      <span className="font-mono-tech text-[11px] text-[#565e70]">
                        {rule.comment}
                      </span>
                    )}
                  </div>
                  <p className="font-mono-tech text-[11px] text-[#8b93a7] break-all">
                    {rule.raw}
                  </p>
                </div>

                {rule.ip && (
                  <button
                    type="button"
                    disabled={Boolean(releasing)}
                    onClick={() => onReleaseIp(rule.ip)}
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
    </section>
  )
}
