import { useState } from 'react'
import { ShieldAlert, ShieldCheck } from 'lucide-react'
import { formatUtcTime } from '../api'

function shortHash(hash) {
  if (!hash || hash === 'GENESIS') return hash || '—'
  if (hash.length <= 16) return hash
  return `${hash.slice(0, 10)}…${hash.slice(-6)}`
}

export default function AuditPanel({
  entries = [],
  verifyResult = null,
  verifying = false,
  onVerify,
}) {
  const [expandedId, setExpandedId] = useState(null)
  const isValid = verifyResult?.valid !== false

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
          <h3 className="text-xs font-semibold tracking-tight">Audit Ledger</h3>
          {verifyResult && (
            <span
              className="inline-flex items-center gap-1 font-mono-tech text-[11px] px-2 py-0.5 rounded border"
              style={{
                borderColor: isValid ? 'var(--hmg-safe)' : 'var(--hmg-danger)',
                color: isValid ? 'var(--hmg-safe)' : 'var(--hmg-danger)',
                backgroundColor: 'var(--hmg-well)',
              }}
            >
              {isValid ? (
                <>
                  <ShieldCheck className="w-3 h-3" />
                  <span>Valid ({verifyResult.checked_records})</span>
                </>
              ) : (
                <>
                  <ShieldAlert className="w-3 h-3" />
                  <span>Broken #{verifyResult.broken_at_id}</span>
                </>
              )}
            </span>
          )}
        </div>

        <button
          type="button"
          onClick={onVerify}
          disabled={verifying}
          className="px-2.5 py-1 text-[11px] font-medium rounded border disabled:opacity-50"
          style={{
            backgroundColor: 'var(--hmg-well)',
            borderColor: 'var(--hmg-border-strong)',
            color: 'var(--hmg-text-primary)',
          }}
        >
          {verifying ? 'Verifying...' : 'Verify Hash Chain'}
        </button>
      </div>

      {entries.length === 0 ? (
        <div
          className="px-4 py-5 text-xs"
          style={{ color: 'var(--hmg-text-muted)' }}
        >
          No audit ledger records yet.
        </div>
      ) : (
        <div className="divide-y max-h-[520px] overflow-y-auto" style={{ borderColor: 'var(--hmg-border)' }}>
          {entries.map((entry) => {
            const expanded = expandedId === entry.id
            const brokenHere =
              verifyResult &&
              !verifyResult.valid &&
              verifyResult.broken_at_id === entry.id

            return (
              <div
                key={entry.id}
                className="px-4 py-2.5 border-b last:border-b-0"
                style={{
                  borderColor: 'var(--hmg-border)',
                  borderLeftWidth: brokenHere ? '2px' : '0px',
                  borderLeftColor: 'var(--hmg-danger)',
                }}
              >
                <button
                  type="button"
                  onClick={() => setExpandedId(expanded ? null : entry.id)}
                  className="w-full text-left flex flex-wrap items-center justify-between gap-2"
                >
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <span
                      className="font-mono-tech text-[11px]"
                      style={{ color: 'var(--hmg-text-muted)' }}
                    >
                      #{entry.id}
                    </span>
                    <span className="font-mono-tech text-xs font-medium">
                      {entry.action}
                    </span>
                    <span
                      className="font-mono-tech text-[11px] px-1.5 py-0.5 rounded border"
                      style={{
                        borderColor: 'var(--hmg-border)',
                        backgroundColor: 'var(--hmg-well)',
                        color: 'var(--hmg-text-secondary)',
                      }}
                    >
                      {entry.actor}
                    </span>
                  </div>

                  <div className="flex items-center gap-3 font-mono-tech text-[11px]">
                    <span
                      style={{ color: 'var(--hmg-text-muted)' }}
                      title={entry.curr_hash}
                    >
                      {shortHash(entry.curr_hash)}
                    </span>
                    <span style={{ color: 'var(--hmg-text-muted)' }}>
                      {formatUtcTime(entry.timestamp)}
                    </span>
                  </div>
                </button>

                {expanded && (
                  <pre
                    className="mt-2 rounded border p-3 font-mono-tech text-[11px] overflow-x-auto whitespace-pre-wrap break-all"
                    style={{
                      backgroundColor: 'var(--hmg-terminal-bg)',
                      borderColor: 'var(--hmg-terminal-border)',
                      color: 'var(--hmg-terminal-fg)',
                    }}
                  >
                    {`prev_hash: ${entry.prev_hash}\ncurr_hash: ${entry.curr_hash}\npayload:   ${entry.payload_json}`}
                  </pre>
                )}
              </div>
            )
          })}
        </div>
      )}
    </section>
  )
}
