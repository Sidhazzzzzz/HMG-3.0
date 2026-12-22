import { useState } from 'react'
import { ChevronDown, ChevronRight, RefreshCw } from 'lucide-react'

export default function FirewallPanel({
  firewallState = {
    table: 'inet hmg_guard',
    set: 'quarantined_ips',
    raw: '',
    elements: [],
    count: 0,
  },
  loading = false,
  busyAction = null,
  onRefresh,
  onReleaseIp,
}) {
  const [showRaw, setShowRaw] = useState(true)
  const elements = firewallState?.elements || firewallState?.rules || []
  const rawOutput = firewallState?.raw || ''

  return (
    <section
      className="border rounded-md overflow-hidden flex flex-col"
      style={{
        backgroundColor: 'var(--hmg-surface)',
        borderColor: 'var(--hmg-border)',
      }}
    >
      <div
        className="px-4 h-10 border-b flex flex-wrap items-center justify-between gap-2"
        style={{ borderColor: 'var(--hmg-border)' }}
      >
        <div className="flex items-center gap-2">
          <h3 className="text-xs font-semibold tracking-tight">
            Kernel nftables
          </h3>
          <span
            className="font-mono-tech text-[11px]"
            style={{ color: 'var(--hmg-text-muted)' }}
          >
            {firewallState?.table || 'inet hmg_guard'} ·{' '}
            {firewallState?.set || 'quarantined_ips'}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <span
            className="font-mono-tech text-[11px] px-1.5 py-0.5 rounded border"
            style={{
              backgroundColor: 'var(--hmg-well)',
              borderColor: 'var(--hmg-border)',
            }}
          >
            {elements.length} active
          </span>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            aria-label="Refresh nftables state"
            className="h-7 w-7 rounded border flex items-center justify-center disabled:opacity-50"
            style={{
              backgroundColor: 'var(--hmg-well)',
              borderColor: 'var(--hmg-border)',
              color: 'var(--hmg-text-secondary)',
            }}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {elements.length === 0 ? (
        <div
          className="px-4 py-5 text-xs"
          style={{ color: 'var(--hmg-text-muted)' }}
        >
          No IP addresses currently quarantined in{' '}
          <span className="font-mono-tech">
            {firewallState?.set || 'quarantined_ips'}
          </span>
          .
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr
                className="border-b font-mono-tech text-[10px] uppercase tracking-wider"
                style={{
                  backgroundColor: 'var(--hmg-well)',
                  borderColor: 'var(--hmg-border)',
                  color: 'var(--hmg-text-muted)',
                }}
              >
                <th className="px-4 py-2 font-medium">IPv4</th>
                <th className="px-4 py-2 font-medium">Action</th>
                <th className="px-4 py-2 font-medium">Timeout</th>
                <th className="px-4 py-2 font-medium">Expires</th>
                <th className="px-4 py-2 font-medium text-right">Control</th>
              </tr>
            </thead>
            <tbody className="divide-y" style={{ borderColor: 'var(--hmg-border)' }}>
              {elements.map((entry) => {
                const releasing = entry.ip && busyAction === `release:${entry.ip}`
                return (
                  <tr
                    key={`${entry.ip}-${entry.raw || ''}`}
                    className="border-b last:border-b-0 h-10"
                    style={{ borderColor: 'var(--hmg-border)' }}
                  >
                    <td className="px-4 font-mono-tech font-medium">{entry.ip}</td>
                    <td
                      className="px-4 font-mono-tech text-[11px] font-semibold"
                      style={{ color: 'var(--hmg-danger)' }}
                    >
                      DROP
                    </td>
                    <td
                      className="px-4 font-mono-tech text-[11px]"
                      style={{ color: 'var(--hmg-text-secondary)' }}
                    >
                      {entry.timeout || '—'}
                    </td>
                    <td
                      className="px-4 font-mono-tech text-[11px]"
                      style={{ color: 'var(--hmg-warn)' }}
                    >
                      {entry.expires || '—'}
                    </td>
                    <td className="px-4 text-right">
                      {entry.ip && (
                        <button
                          type="button"
                          disabled={Boolean(releasing)}
                          onClick={() => onReleaseIp(entry.ip)}
                          className="px-2.5 py-1 text-[11px] font-medium rounded border disabled:opacity-50"
                          style={{
                            borderColor: 'var(--hmg-border-strong)',
                            backgroundColor: 'var(--hmg-well)',
                          }}
                        >
                          {releasing ? 'Releasing...' : 'Release'}
                        </button>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Always-dark terminal output */}
      <div
        className="border-t"
        style={{
          borderColor: 'var(--hmg-terminal-border)',
          backgroundColor: 'var(--hmg-terminal-bg)',
        }}
      >
        <button
          type="button"
          onClick={() => setShowRaw((prev) => !prev)}
          className="w-full px-4 py-2 flex items-center gap-1.5 text-[11px] font-mono-tech"
          style={{ color: 'var(--hmg-terminal-muted)' }}
        >
          {showRaw ? (
            <ChevronDown className="w-3.5 h-3.5" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5" />
          )}
          <span>sudo nft list table inet hmg_guard</span>
        </button>
        {showRaw && (
          <pre
            className="px-4 pb-3.5 pt-1 font-mono-tech text-[11px] leading-relaxed overflow-x-auto"
            style={{ color: 'var(--hmg-terminal-fg)' }}
          >
            {rawOutput || '(no table output)'}
          </pre>
        )}
      </div>
    </section>
  )
}
